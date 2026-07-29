"""Podman identity — instance_id (secrets key) vs podman_container (runtime name).

Naming rule: location = slug of the host where the database runs.
  local machine  → "local"
  remote VM      → VM name slug (same slug as the Podman connection name)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from forgedb.container.runtime_identity import BACKEND_LIMA_NATIVE_PODMAN

def pod_location(vm_name: str = "") -> str:
    """Return the location slug for a Podman host.

    Accepts only two forms:
      - Empty string / omitted  → ``"local"`` (native Podman machine)
      - Registered vmp secret name ending in a ≥8-digit epoch
        (e.g. ``robert-lee-vmp-vm-centralus-1779930836``) → ``"vm-{epoch}"``

    Raw IPs or hostnames are no longer accepted.  Register BYO hosts first:
        forgedb setup setup-remote <host>
    then pass the returned secret name here.
    """
    if not vm_name:
        return "local"
    parts = vm_name.rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit() and len(parts[1]) >= 8:
        return f"vm-{parts[1]}"
    raise ValueError(
        f"'{vm_name}' is not a registered vmp secret name. "
        "Register the host first:  forgedb setup setup-remote <host>"
    )


@dataclass(frozen=True)
class PodmanIdentity:
    instance_id: str
    container: str
    volume: str
    location: str
    mac_target: str


def _identity_service(service: str, ver_major: str, source_token: str) -> str:
    """Return the service segment used for the stable conn blob identity.

    The version and source token are always included so that container names
    are unambiguous across engine versions and source registries
    (e.g. ``mssql-2022-mcr`` vs ``mssql-2012-dockerhub``, ``ora-23ai-gvenzl``
    vs ``ora-19c-oci``).  ``effective_source()`` resolves the source token from
    the explicit ``--source`` argument, the operator override (Oracle), or the
    engine's declared default registry (all others).
    """
    if source_token:
        return f"{service}-{ver_major}-{source_token}"
    return f"{service}-{ver_major}"


def resolve_podman_identity(
    pfx: str,
    service: str,
    ver_major: str,
    source_token: str,
    epoch: int,
    *,
    location: str = "local",
    mac_target: str = BACKEND_LIMA_NATIVE_PODMAN,
) -> PodmanIdentity:
    """Compute instance_id and podman_container from naming SSOT.

    Container name and instance_id are unified: both equal ``n.server``,
    the same formula used for VM names and cloud database names.  The
    ``location`` slug is ``"local"`` or ``"vm-{vm_epoch}"`` from
    ``pod_location(vm_name)``.
    """
    from forgedb.core.names import CONVENTION

    n = CONVENTION.db_names(
        pfx,
        _identity_service(service, ver_major, source_token),
        location,
        epoch,
    )
    return PodmanIdentity(
        instance_id=n.server,
        container=n.server,
        volume=f"{n.server}-data",
        location=location,
        mac_target=mac_target,
    )


def build_reachability(
    *,
    location: str,
    dial_host: str = "127.0.0.1",
    dial_port: int,
    podman_connection: str,
    transport: str = "ssh_socket",
    mac_target: str = BACKEND_LIMA_NATIVE_PODMAN,
    ssh: dict[str, Any] | None = None,
    parent_vm: str = "",
    host_id: str = "local",
) -> dict[str, Any]:
    """Reachability sub-object for conn blob activation.

    dial_host  — direct-TCP host for DB connections:
                 ``"127.0.0.1"`` for local (gvproxy maps Mac:port → container),
                 VM public FQDN for remote (NSG opens port range 30000-30063).
    dial_port  — container host-port (same on both Mac and VM — no SSH tunnel).
    """
    r: dict[str, Any] = {
        "location": location,
        "dial_host": dial_host,
        "dial_port": dial_port,
        "podman_connection": podman_connection,
        "transport": transport,
        "mac_target": mac_target,
        "host_id": host_id,
    }
    if ssh:
        r["ssh"] = ssh
    if parent_vm:
        r["parent_vm"] = parent_vm
    return r


def finalize_podman_blob(
    blob: dict[str, Any],
    *,
    instance_id: str,
    podman_container: str,
    podman_volume: str,
    location: str,
    reachability: dict[str, Any],
    parent_vm: str = "",
) -> dict[str, Any]:
    """Merge Podman identity fields into a conn blob after configure().

    With unified naming, ``podman_container == instance_id``.  The field is
    kept explicitly so teardown, MCP, and lsec.resolve can all find the blob
    by scanning the ``podman_container`` field — including old blobs written
    before unification that still carry the longer legacy container name.
    ``podman_volume`` is the data volume name (``instance_id + "-data"``).
    """
    blob["instance_id"] = instance_id
    blob["server_name"] = instance_id
    blob["podman_container"] = podman_container
    blob["podman_volume"] = podman_volume
    blob["location"] = location
    blob["reachability"] = reachability
    if parent_vm:
        blob["parent_vm"] = parent_vm
    return blob


def activate_from_blob(blob: dict[str, Any]) -> None:
    """Restore the Podman connection + DB port forward from blob reachability.

    Unified activation: every host (local Podman Machine / Lima VM and remote
    VM) is reached the same way — SSH socket tunnel + DB port forward — via
    ``hosts.activate``.  Blobs written by the direct ``provision``/``configure``
    test path (no ``reachability.ssh``) fall back to selecting the Podman
    connection directly via ``hosts.select_local_connection``.
    """
    reach = blob.get("reachability")
    if not isinstance(reach, dict):
        raise SystemExit(
            "Conn blob is incomplete (missing 'reachability') — setup likely failed before "
            "configure finished. For local Podman: run 'teardown --server <instance_id>' to "
            "clean up, then re-run setup."
        )

    if reach.get("transport") in ("ssh_tunnel", "ssh_socket") and isinstance(reach.get("ssh"), dict):
        from forgedb.container.hosts import activate, host_from_blob

        # activate() opens the Podman API socket tunnel and calls set_db_host()
        # with the SSH endpoint host — "127.0.0.1" for local or VM FQDN for
        # remote — so readiness_host() returns the right direct-TCP host.
        # No SSH port tunnel for the DB port: connections are direct TCP
        # (gvproxy on local, NSG-opened port range on remote VMs).
        activate(host_from_blob(blob))
        return

    # Degraded fallback: test-path blobs have no reachability.ssh block.
    # If the blob recorded an explicit podman_connection name use it directly;
    # otherwise derive the connection from mac_target via the shared helper.
    from forgedb.container import set_connection, set_runtime
    from forgedb.container.hosts import select_local_connection
    explicit_conn = reach.get("podman_connection")
    if isinstance(explicit_conn, str) and explicit_conn:
        set_connection(explicit_conn)
        set_runtime("podman")
    else:
        select_local_connection(reach.get("mac_target", ""))

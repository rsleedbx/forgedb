"""Resolve the GCE zone for a Podman host VM (zone is required; region is not enough)."""
from __future__ import annotations

from forgedb.clouds.gcp.resolve import _gcloud  # reuse the gcloud config reader


def resolve_gcp_zone(cfg: object, state: object | None, region: str) -> str:
    """Resolve the GCE zone.

    Order: state > cfg.gcp.zone > `gcloud config compute/zone` > first zone of
    *region* (region + "-a"). The discovered value is written back to state so
    teardown targets the same zone the VM was provisioned in.
    """
    saved = state.get("infra/gcp_zone") if state is not None else ""
    cfg_zone = getattr(getattr(cfg, "gcp", object()), "zone", "") or ""
    zone = saved or cfg_zone or _gcloud("compute/zone") or f"{region}-a"
    if state is not None and not saved:
        state.put("infra/gcp_zone", zone)
    return zone

"""Postgres volume-mount helpers (no heavy imports — safe to test directly)."""
from __future__ import annotations

import re


def pg_major_int(ver_major: str) -> int:
    """Extract the leading integer from a Postgres version string.

    Examples: "17" -> 17, "18" -> 18, "19beta2" -> 19, "16.4" -> 16.
    Returns 0 for unparseable strings (treated as <18, safe default).
    """
    m = re.match(r"(\d+)", ver_major)
    return int(m.group(1)) if m else 0


def volume_path_for_ver(ver) -> str:
    """Return the correct Podman volume mount path for a Postgres VersionSpec.

    Postgres 18+ changed the Docker VOLUME from /var/lib/postgresql/data to
    /var/lib/postgresql (PGDATA becomes /var/lib/postgresql/{major}/docker).
    Mounting at the old /data path causes the entrypoint to exit immediately
    with an error about incompatible layout.
    """
    if pg_major_int(ver.major) >= 18:
        return "/var/lib/postgresql"
    return "/var/lib/postgresql/data"

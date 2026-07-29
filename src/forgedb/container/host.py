"""
Host-side helpers: timezone discovery, Podman authfile flag for registry login.
"""
from __future__ import annotations

import os
from pathlib import Path

from forgedb.container.runtime import get_runtime


def host_timezone() -> str:
    """Return the IANA timezone name of the host (e.g. 'America/Chicago').

    Reads /etc/localtime symlink target. Falls back to 'UTC' on Linux hosts or
    inside containers where the symlink isn't set.
    """
    try:
        target = os.readlink("/etc/localtime")
        if "zoneinfo/" in target:
            return target.split("zoneinfo/")[-1]
    except (OSError, ValueError):
        pass
    return "UTC"


def host_authfile_flags() -> list[str]:
    """Return ["--authfile", "<path>"] for Podman registry auth, or [].

    Docker reads ~/.docker/config.json automatically.
    --authfile is a subcommand-level flag (podman pull/run/push), NOT global.
    """
    if get_runtime() != "podman":
        return []
    auth = Path.home() / ".config" / "containers" / "auth.json"
    if auth.exists():
        return ["--authfile", str(auth)]
    return []

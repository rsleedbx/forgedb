"""
Pre-provision disk space guard with automatic image cleanup.

Called by podman.provision() before starting each container.  If free
space on the Podman VM drops below MIN_FREE_GB:

  1. Remove superseded image versions — tags for a known repository that are
     not referenced by any lts / latest alias in engines.yaml.
     Example: icr.io/db2_community/db2:12.1.0.0 when 12.1.4.0 is pinned.

  2. Remove cached images — live daemon copies of images already saved to
     IMAGE_CACHE_DIR as tarballs; they are reloaded on demand by
     podman_ensure_image / podman_image_load on the next provision call.

Raises SystemExit with a clear message if free space is still below the
threshold after cleanup.

exclude_image is passed by provision() so the image it is about to pull /
start is never removed, avoiding a pointless pull-after-delete cycle.
"""

from __future__ import annotations

import subprocess
import sys
from typing import Optional


# Minimum free space (GiB) that triggers cleanup before provision.
# 3 GiB covers Oracle init (~2 GB working space) with headroom.
MIN_FREE_GB: float = 3.0


# ── Disk space query ─────────────────────────────────────────────────────────


def _vm_free_bytes() -> int:
    """Return free bytes on the container-storage filesystem, or sys.maxsize on error.

    Tries in order:
      1. Lima VMs (rosetta2 or qemu) — limactl shell, read /.
      2. Linux native-podman — read host df directly.
      3. Unknown / remote — returns sys.maxsize so provisioning is not blocked.
    """
    import platform
    from forgedb.container.runtime import (
        LIMA_VMS,
        LIMA_VZ_VM,
        QEMU_VM,
        get_connection,
    )

    conn = get_connection()
    is_lima_local = conn in LIMA_VMS  # either rosetta2 or qemu Lima VM

    # ── 1. Lima VMs (macOS default) ───────────────────────────────────────────
    if is_lima_local:
        try:
            vm = conn if conn in (LIMA_VZ_VM, QEMU_VM) else LIMA_VZ_VM
            r = subprocess.run(
                ["limactl", "shell", vm, "--", "df", "-Pk", "/"],
                capture_output=True,
                text=True,
                timeout=12,
            )
            for line in r.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    return int(parts[3]) * 1024  # 1-KB blocks → bytes
        except Exception:
            pass

    # ── 2. Linux native-podman — read host filesystem directly ────────────────
    if platform.system() != "Darwin":
        try:
            r = subprocess.run(
                ["df", "-Pk", "/"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            for line in r.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    return int(parts[3]) * 1024
        except Exception:
            pass

    # ── 3. Fallback — don't block provisioning ────────────────────────────────
    return sys.maxsize


# ── Image catalogue helpers ───────────────────────────────────────────────────


def _pinned_refs() -> dict[str, set[str]]:
    """Return {repo: {pinned_tag, ...}} for every image referenced in engines.yaml.

    Covers all engines, all sources, every explicit version in the images map.
    Used to distinguish "current" tags from "superseded" ones.
    """
    from forgedb.core.versions import SOURCES

    pinned: dict[str, set[str]] = {}
    for srcs in SOURCES.values():
        for src in srcs:
            for image in src.versions.values():
                ref = image.ref
                repo, _, tag = ref.partition(":")
                pinned.setdefault(repo, set())
                if tag:
                    pinned[repo].add(tag)
    return pinned


def _superseded_images(exclude: Optional[str] = None) -> list[str]:
    """Return image:tag refs in the local daemon that are not pinned in engines.yaml.

    Only considers repositories that appear in engines.yaml (so random third-party
    images like alpine are never touched).
    exclude: image:tag to skip (the one we are about to provision).
    """
    import docker
    from forgedb.container.client import client
    from forgedb.container.runtime import get_connection

    pinned = _pinned_refs()
    result: list[str] = []
    try:
        for img in client(get_connection()).images.list():
            for tag in img.tags or []:
                if tag == exclude:
                    continue
                repo, _, ver = tag.partition(":")
                if repo in pinned and ver and ver not in pinned[repo]:
                    result.append(tag)
    except (docker.errors.DockerException, Exception):
        pass
    return result


def _cached_images(exclude: Optional[str] = None) -> list[str]:
    """Return image:tag refs that are in the daemon AND already saved to IMAGE_CACHE_DIR.

    These can be removed safely — podman_ensure_image reloads from the tarball.
    exclude: image:tag to skip.
    """
    import docker
    from forgedb.container.client import client
    from forgedb.container.images import image_cache_glob, inspect_image_arch
    from forgedb.container.runtime import get_connection
    from forgedb.core.paths import IMAGE_CACHE_DIR

    if not IMAGE_CACHE_DIR.exists():
        return []

    result: list[str] = []
    try:
        for img in client(get_connection()).images.list():
            for tag in img.tags or []:
                if tag == exclude:
                    continue
                arch = inspect_image_arch(tag) or "amd64"
                glob = image_cache_glob(tag, arch)
                if any(IMAGE_CACHE_DIR.glob(glob)):
                    result.append(tag)
    except (docker.errors.DockerException, Exception):
        pass
    return result


def _remove_image(ref: str) -> None:
    from forgedb.container.images import podman_image_rm

    podman_image_rm(ref)


# ── Public entry point ────────────────────────────────────────────────────────


def maybe_cleanup(
    exclude_image: str = "",
    min_free_gb: float = MIN_FREE_GB,
) -> None:
    """Check VM free space; prune stale images if below *min_free_gb* GiB.

    Parameters
    ----------
    exclude_image:
        Full image:tag we are about to provision.  It is never removed, even if
        it is superseded or cached, to avoid a pointless pull-after-delete cycle.
    min_free_gb:
        Cleanup threshold.  Default: MIN_FREE_GB (3 GiB).  Set lower for
        environments with small VM disks; set higher for Oracle-heavy workflows.
    """
    free = _vm_free_bytes()
    threshold = int(min_free_gb * 1024**3)

    if free >= threshold:
        return

    free_gb = free / 1024**3
    print(
        f"==> VM disk low ({free_gb:.1f} GB free, need {min_free_gb:.0f} GB)"
        " — scanning for reclaimable images"
    )

    removed: list[str] = []

    # ── 1. Superseded versions ────────────────────────────────────────────────
    superseded = _superseded_images(exclude=exclude_image)
    if superseded:
        print(
            f"    [{len(superseded)}] superseded image(s) to remove: "
            + ", ".join(superseded)
        )
        for ref in superseded:
            _remove_image(ref)
            removed.append(ref)

    # ── 2. Cached copies already on disk ─────────────────────────────────────
    already_removed = set(removed)
    cached = [
        c for c in _cached_images(exclude=exclude_image) if c not in already_removed
    ]
    if cached:
        print(
            f"    [{len(cached)}] image(s) already saved to disk cache: "
            + ", ".join(cached)
        )
        for ref in cached:
            _remove_image(ref)
            removed.append(ref)

    if not removed:
        print("    No reclaimable images found.")

    # ── 3. Re-check free space ────────────────────────────────────────────────
    free_after = _vm_free_bytes()
    free_after_gb = free_after / 1024**3

    if removed:
        freed_msg = (
            f"    Removed {len(removed)} image(s); {free_after_gb:.1f} GB now free"
        )
        print(freed_msg)

    if free_after < threshold:
        raise SystemExit(
            f"\nInsufficient disk space in the Podman VM after cleanup.\n"
            f"  Available: {free_after_gb:.1f} GB\n"
            f"  Required : {min_free_gb:.0f} GB\n"
            f"\nTips to free more space:\n"
            f"  podman volume prune          # remove dangling data volumes\n"
            f"  podman system prune -a       # remove all unused images + volumes\n"
        )

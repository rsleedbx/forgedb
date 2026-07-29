"""
Image cache helpers and image inspection / pull / save / load.

Cache filename convention (image_cache_name):
    <repo_with_slashes_replaced>__<tag>__<version>__<id12>__<arch>.tar
Empty version/id slots produce '____' so the column count stays consistent
and image_cache_glob() can match with a single '*' wildcard.
"""
from __future__ import annotations

import platform
import re
import subprocess
from pathlib import Path
from typing import Optional, Union

from forgedb.container.client import cli_base
from forgedb.container.runtime import get_connection, podman_bin


# ── Image cache naming ────────────────────────────────────────────────────────

def image_cache_name(image: str, arch: str, version: str = "", image_id: str = "") -> str:
    """Canonical filename for a cached image tar."""
    repo, _, tag = image.partition(":")
    safe_repo = re.sub(r"/", "_", repo)
    ver_str = version or ""
    id_str = image_id[:12] if image_id else ""
    return f"{safe_repo}__{tag}__{ver_str}__{id_str}__{arch}.tar"


def image_cache_glob(image: str, arch: str) -> str:
    """Glob pattern matching any cached tar for image+arch."""
    repo, _, tag = image.partition(":")
    safe_repo = re.sub(r"/", "_", repo)
    return f"{safe_repo}__{tag}__*__{arch}.tar"


# ── Image inspection ──────────────────────────────────────────────────────────

def podman_image_exists(image: str) -> bool:
    """Return True if the image is in the local Podman/Docker store.

    Uses the CLI (``podman image exists``) so the result is correct even when
    the docker-py REST-API socket is stale (e.g. after a Podman Machine restart
    without a gvproxy reload).
    """
    cmd = cli_base(get_connection()) + ["image", "exists", image]
    r = subprocess.run(cmd, capture_output=True)
    return r.returncode == 0


def podman_image_rm(image: str) -> None:
    """Remove an image from the daemon store, force=True. No-op if absent."""
    conn = get_connection()
    conn_flag = ["--connection", conn] if conn else []
    subprocess.run([podman_bin()] + conn_flag + ["rmi", "--force", image], capture_output=True)


def inspect_image_arch(image: str) -> Optional[str]:
    """Return 'arm64' / 'amd64' / None for a locally-stored image."""
    conn = get_connection()
    conn_flag = ["--connection", conn] if conn else []
    cmd = [podman_bin()] + conn_flag + ["image", "inspect", "--format", "{{.Architecture}}", image]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        raw = r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return None
    if raw in ("arm64", "aarch64"):
        return "arm64"
    if raw in ("amd64", "x86_64"):
        return "amd64"
    return raw or None


def inspect_image_id(image: str) -> str:
    """Return short image ID (12 hex chars), or '' if not present."""
    conn = get_connection()
    conn_flag = ["--connection", conn] if conn else []
    cmd = [podman_bin()] + conn_flag + ["image", "inspect", "--format", "{{.Id}}", image]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        raw = r.stdout.strip() if r.returncode == 0 else ""
        return raw[:12] if raw else ""
    except Exception:
        return ""


def _strip_pkg_suffix(v: str) -> str:
    """Remove distro packaging suffix: '16.13-1.pgdg13+1' -> '16.13'."""
    return re.split(r"-\d", v)[0]


def inspect_image_version(image: str, conn_flag: Optional[list] = None) -> str:
    """Return the database engine version string for a locally-stored image.

    Priority per engine (derived from empirical inspection of each image):

      SQL Server  com.microsoft.version label    16.0.4245.2
      MySQL       MYSQL_VERSION env var          8.0.46
      PostgreSQL  PG_VERSION env var             16.13
      MongoDB     MONGO_VERSION env var          7.0.32
      Informix    APP_VERSION env var            15.0.1.0.3
      MariaDB     OCI label (correct for MariaDB) 11.4.10
      Oracle      ORACLE_HOME path segment       26ai
      DB2         image tag                      11.5.9.0

    The OCI label org.opencontainers.image.version is checked LAST for most
    engines because Ubuntu-based images (SQL Server, MongoDB) set it to the
    Ubuntu base version (22.04), not the database version.  Product-specific
    env vars and vendor labels are always checked first.

    Returns '' when the image is not in the local store or version is
    undetectable; callers fall back to treating the snapshot as unversioned.
    """
    flags = list(conn_flag or [])

    def _podman(fmt: str) -> str:
        cmd = [podman_bin()] + flags + ["image", "inspect", "--format", fmt, image]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            val = r.stdout.strip()
            return val if val and val != "<no value>" else ""
        except Exception:
            return ""

    is_db2  = "db2"  in image.lower()
    is_mssql = "mssql" in image.lower() or "sqlserver" in image.lower()

    # ── SQL Server: Microsoft's own label carries the exact binary version. ──
    # The OCI label on MSSQL images reflects the Ubuntu base (22.04), not SQL Server.
    if is_mssql:
        v = _podman('{{index .Config.Labels "com.microsoft.version"}}')
        if v:
            return _strip_pkg_suffix(v)

    # ── Product-specific env vars (always carry the database engine version). ──
    # Checked before generic OCI labels because Ubuntu-based images (MongoDB,
    # SQL Server) set org.opencontainers.image.version to the Ubuntu version.
    env_block = _podman("{{range .Config.Env}}{{println .}}{{end}}")
    env: dict[str, str] = {}
    for line in env_block.splitlines():
        key, sep, val = line.partition("=")
        if sep:
            env[key.strip()] = val.strip()

    for key in ("MYSQL_VERSION", "PG_VERSION", "MONGO_VERSION", "APP_VERSION"):
        if env.get(key):
            return _strip_pkg_suffix(env[key])

    # ── Oracle: version encoded in the ORACLE_HOME path (e.g. "26ai"). ──
    oracle_home = env.get("ORACLE_HOME", "")
    if oracle_home and "/product/" in oracle_home:
        segment = oracle_home.split("/product/")[1].split("/")[0]
        if segment:
            return segment

    # ── Generic OCI label — correct for MariaDB; skipped for DB2 and MSSQL. ──
    # MariaDB sets org.opencontainers.image.version=11.4.10 (correct).
    # DB2 sets Labels.version=8.8 (RHEL version, wrong); skip both labels.
    if not is_db2 and not is_mssql:
        v = _podman('{{index .Config.Labels "org.opencontainers.image.version"}}')
        if v:
            return _strip_pkg_suffix(v)

    # ── DB2: no label or env var carries the engine version; use the image tag. ──
    # e.g. icr.io/db2_community/db2:11.5.9.0 → "11.5.9.0".
    if is_db2:
        tag = image.split(":")[-1] if ":" in image else ""
        if tag and re.match(r"^\d+\.\d+", tag):
            return tag

    return ""


# ── Image pull with arch fallback ─────────────────────────────────────────────

_host_arch_cache: dict[str, str] = {}


def _remote_host_arch(conn: Optional[str]) -> Optional[str]:
    """Return 'amd64' or 'arm64' for the Podman host at *conn* (None = local).

    For remote connections, queries the Docker-compatible /info endpoint via
    the already-open SSH socket tunnel (fast, no new SSH session).  Falls back
    to the CLI with a short timeout.  Result is cached per connection string.
    Returns None on error (caller falls back to local platform detection).
    """
    if conn is None:
        return None

    if conn in _host_arch_cache:
        return _host_arch_cache[conn]

    # Fast path: use the docker-py socket (already tunnelled, no new SSH setup).
    try:
        from forgedb.container.client import client as _get_client
        info = _get_client(conn).info()
        raw  = info.get("Architecture", "").lower()
        if raw in ("arm64", "aarch64"):
            result: Optional[str] = "arm64"
        elif raw in ("amd64", "x86_64"):
            result = "amd64"
        else:
            result = None
        if result:
            _host_arch_cache[conn] = result
            return result
    except Exception:
        pass

    # Slow fallback: CLI with a generous but bounded timeout.
    try:
        r = subprocess.run(
            cli_base(conn) + ["info", "--format", "{{.Host.Arch}}"],
            capture_output=True, text=True, timeout=20,
        )
        raw = r.stdout.strip().lower() if r.returncode == 0 else ""
    except Exception:
        raw = ""

    if raw in ("arm64", "aarch64"):
        result = "arm64"
    elif raw in ("amd64", "x86_64"):
        result = "amd64"
    else:
        return None

    _host_arch_cache[conn] = result
    return result


def pull_with_arch_fallback(image: str) -> str:
    """Pull image choosing the best platform for the Podman host; return the arch.

    For local arm64 hosts: try linux/arm64 then linux/amd64.
    For local/remote amd64 hosts: pull without --platform, return 'amd64'.
    For remote hosts: query the remote Podman arch first so arm64 Mac pulling
    to an x86_64 VM correctly chooses amd64.

    Uses the CLI so this works even when the docker-py socket is stale.
    """
    conn = get_connection()
    base = cli_base(conn)

    # Determine the target host's architecture.
    # For remote connections, the remote arch overrides local platform.machine().
    if conn:
        host_arch = _remote_host_arch(conn)
        if host_arch is None:
            raise RuntimeError(
                f"Cannot detect architecture of remote Podman host {conn!r}. "
                "Ensure the Podman connection is established before pulling images."
            )
    else:
        m = platform.machine().lower()
        if m in ("arm64", "aarch64"):
            host_arch = "arm64"
        elif m in ("x86_64", "amd64"):
            host_arch = "amd64"
        else:
            raise RuntimeError(f"Unrecognised local machine architecture: {platform.machine()!r}")

    if host_arch != "arm64":
        # Always pass --platform linux/amd64 explicitly for amd64 targets.
        # Without it, a Podman client running on an arm64 Mac (Apple Silicon)
        # forwards its own platform preference to the remote daemon, causing
        # the registry to serve linux/arm64 even though the VM is x86_64.
        # The explicit flag overrides that client-side preference.
        subprocess.run(base + ["pull", "--platform", "linux/amd64", image], check=True)
        return "amd64"

    last_exc: Optional[Exception] = None
    for arch in ("arm64", "amd64"):
        r = subprocess.run(
            base + ["pull", "--platform", f"linux/{arch}", image],
            capture_output=True, text=True,
        )
        if r.returncode == 0:
            actual = inspect_image_arch(image) or arch
            if actual != arch:
                print(f"    pulled {image} linux/{actual} (registry served {actual}; no {arch} manifest)")
            else:
                print(f"    pulled {image} linux/{actual}")
            return actual
        last_exc = RuntimeError(r.stderr.strip())
        print(f"    linux/{arch} not available for {image} - trying next platform...")
    assert last_exc is not None
    raise last_exc


def podman_ensure_image(image: str, cache_dir: Optional[Path] = None) -> str:
    """Ensure the image is in the store for the active Podman host; return arch.

    For local connections (native / Lima) the Mac image cache is checked first
    before pulling from the registry.

    For remote SSH connections the image is pulled directly on the remote host
    from the registry (fast: the remote uses its own internet).  Uploading the
    Mac cache tar over the SSH tunnel is only attempted as a fallback when the
    remote pull fails (e.g. private registry unreachable from the remote).  The
    Mac cache is never written for remote connections — ``podman save`` via a
    remote connection would download the image back, which is pointless.

    For remote connections the cached image arch is validated against the remote
    host's architecture.  Only a true mismatch triggers a re-pull: an arm64
    image on an amd64 host (cannot run natively).  amd64-on-arm64 is always
    valid — Rosetta on the Podman Machine, or hardware emulation on a real arm64
    remote — so it is never treated as an error.
    """
    from forgedb.container.remote import is_remote_connection
    from forgedb.core.paths import IMAGE_CACHE_DIR
    effective_cache = cache_dir if cache_dir is not None else IMAGE_CACHE_DIR

    conn = get_connection()
    remote = is_remote_connection(conn)

    arch = inspect_image_arch(image)
    if arch is not None:
        # Validate arch against target host for remote connections.
        if conn:
            host_arch = _remote_host_arch(conn)
            emulation_ok = (
                arch == "amd64"
                and host_arch == "arm64"
            )
            if host_arch and arch != host_arch and not emulation_ok:
                raise RuntimeError(
                    f"Image arch mismatch: {image} is {arch} but host "
                    f"({conn}) is {host_arch}. This is a routing error — "
                    "check the engine's arm64_native flag and macos_backend."
                )
            suffix = " [emulated]" if emulation_ok else ""
            print(f"    [image] already in store: {image} ({arch}){suffix}")
            return arch
        else:
            print(f"    [image] already in local store: {image} ({arch})")
            return arch

    # Remote SSH host: pull directly on the remote from its registry access.
    # Fall back to uploading from the Mac cache only if the remote pull fails.
    if remote:
        try:
            print(f"    [image] pulling from registry on remote host: {image}")
            return pull_with_arch_fallback(image)
        except Exception as exc:
            print(f"    [image] remote pull failed ({exc}); falling back to cache upload")

    # Local path (or remote-pull fallback): load from Mac cache first.
    if effective_cache.exists():
        for host_arch in ("arm64", "amd64"):
            matches = sorted(effective_cache.glob(image_cache_glob(image, host_arch)))
            if matches:
                tar = matches[-1]
                print(f"    [image] loading from cache: {tar.name}")
                podman_image_load(tar)
                loaded_arch = inspect_image_arch(image) or host_arch
                print(f"    [image] loaded {image} ({loaded_arch}) from {tar.name}")
                return loaded_arch

    print(f"    [image] pulling from registry: {image}")
    pulled_arch = pull_with_arch_fallback(image)
    # Auto-cache newly pulled images for local connections only; skip for remote
    # (podman_cache_image on a remote connection would download the image back
    # from the host to the Mac over SSH — slow and pointless).
    if not remote:
        try:
            saved = podman_cache_image(image, effective_cache)
            if saved is not None:
                print(f"    [image] cached: {saved.name}")
        except Exception as exc:
            print(f"    [image] cache save skipped: {exc}")
    return pulled_arch


# ── Image save / load ─────────────────────────────────────────────────────────

def podman_cache_image(image: str, cache_dir: Path) -> Optional[Path]:
    """Save *image* to *cache_dir* using the canonical cache filename.

    Skips if a matching tar already exists.  Returns the path that was written,
    or ``None`` if the image is not in the local store or was already cached.

    This is the save counterpart to ``podman_ensure_image()``:
    ``podman_ensure_image`` loads from cache → pulls from registry.
    ``podman_cache_image`` saves a newly-pulled image so the next run can load
    from cache instead of pulling.
    """
    if not podman_image_exists(image):
        return None
    arch     = inspect_image_arch(image) or "arm64"
    img_ver  = inspect_image_version(image)
    img_id   = inspect_image_id(image)
    tar_name = image_cache_name(image, arch, version=img_ver, image_id=img_id)
    tar_path = cache_dir / tar_name
    if tar_path.exists():
        return None  # already cached
    cache_dir.mkdir(parents=True, exist_ok=True)
    print(f"    [image] saving to cache: {tar_name}")
    podman_image_save(image, tar_path)
    return tar_path


def podman_image_save(image: str, tar_path: Union[str, Path]) -> None:
    """Save an image to a tar archive using the CLI.

    Uses ``podman save`` so this works even when the docker-py socket is stale.
    """
    abs_path = Path(tar_path).expanduser().resolve()
    cmd = cli_base(get_connection()) + ["save", "-o", str(abs_path), image]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(
            f"[podman_image_save] failed for {image!r}: {r.stderr.strip()}"
        )


def podman_image_load(tar_path: Union[str, Path]) -> None:
    """Load an image from a tar archive using the CLI.

    Uses ``podman load`` so this works even when the docker-py socket is stale.
    """
    abs_path = Path(tar_path).expanduser().resolve()
    cmd = cli_base(get_connection()) + ["load", "-i", str(abs_path)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(
            f"[podman_image_load] failed for {abs_path.name!r}: {r.stderr.strip()}"
        )

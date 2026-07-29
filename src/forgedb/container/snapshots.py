"""Volume snapshot operations — single home for all snapshot logic.

Two high-level entry points used by providers/podman.py:

    try_restore(...)  — find and restore a compatible snapshot before
                        starting a container for the first time.
    autosave(...)     — save a snapshot after a successful setup (opt-in
                        via --save-snapshot; disabled by default).

Everything else (naming, Podman volume primitives, SSH workarounds,
sidecar I/O) lives here so snapshot behaviour can be found, understood,
disabled, or swapped out in a single file.

macOS note:
  The Podman remote API does NOT support volume export/import (returns
  "Not Found" in Podman 5.x).  For Podman Machine and Lima connections
  we SSH directly into the VM and run the command there, where the
  macOS /Users tree is accessible via virtiofs.
"""

from __future__ import annotations

import json
import platform
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Union

from forgedb.container.client import cli_base
from forgedb.container.runtime import (
    LIMA_VMS,
    QEMU_VM,
    get_connection,
    podman_bin,
)
from forgedb.container.runtime_identity import (
    CONNECTION_NATIVE_PODMAN,
    CONNECTION_LIMA_QEMU_PODMAN,
)

# Canonical local backend connection names registered by container/hosts.py.
# On macOS all backends reach the Podman daemon over SSH (Lima VMs), so
# volume export/import must be run inside the VM.
_LOCAL_NATIVE_CONN = CONNECTION_NATIVE_PODMAN      # "forgedb-native-podman" (Linux)
_LOCAL_QEMU_CONN = CONNECTION_LIMA_QEMU_PODMAN

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile
    from forgedb.providers.podman import EngineOperator


# ── Naming ───────────────────────────────────────────────────────────────────


def vol_snapshot_name(
    service: str, version: str, source: str, arch: str, db_version: str = ""
) -> str:
    """Canonical filename: <service>__<version>__<source>__<arch>__<db_version>.tar.

    The 5th field is the database engine version string returned by
    ``inspect_image_version()`` (e.g. "8.0.46", "16.13", "26ai", "11.5.9.0").
    This makes snapshots portable across container image rebuilds that ship the
    same database software version — the Docker image hash is irrelevant for
    data compatibility; the engine version is what matters.

    User prefix and runtime target are intentionally omitted — volume data is
    user-independent and ``podman volume import`` works on any connection.
    """
    return f"{service}__{version}__{source}__{arch}__{db_version}.tar"


def vol_snapshot_glob(service: str, version: str, source: str, arch: str) -> str:
    """Glob matching any snapshot for service+version+source+arch."""
    return f"{service}__{version}__{source}__{arch}__*.tar"


# ── SSH workaround helpers ────────────────────────────────────────────────────


def _volume_uses_ssh_workaround() -> bool:
    """True when volume export/import requires the in-VM SSH workaround.

    The Podman remote API does NOT support volume export/import (returns
    "Not Found" in Podman 5.x).  On macOS every local backend reaches the
    daemon over SSH (Podman Machine or a Lima VM). In all those cases the
    only reliable path is to SSH into the VM and run the
    command there, where the macOS /Users tree is accessible via virtiofs.

    On Linux the daemon is local, so volume import/export works directly.
    """
    if platform.system() != "Darwin":
        return False
    conn = get_connection()
    if conn is None:
        return True
    # On macOS, all local connections (Lima VZ and Lima QEMU) go through SSH —
    # the in-VM workaround is always needed. On Linux, _LOCAL_NATIVE_CONN is
    # the host daemon and volume ops work directly (but is_darwin returns False
    # at line 92 above, so this branch is never reached on Linux).
    return conn in (LIMA_VMS | {_LOCAL_NATIVE_CONN, _LOCAL_QEMU_CONN})


def _conn_is_lima_qemu(conn: object) -> bool:
    """True when the active connection targets the forgedb-qemu Lima VM."""
    return conn in LIMA_VMS or conn == _LOCAL_QEMU_CONN


def _lima_vm_name(conn: object) -> str:
    """Resolve the limactl VM name for a Lima/qemu connection."""
    return QEMU_VM if conn == _LOCAL_QEMU_CONN else str(conn)


def _get_podman_machine_ssh() -> dict:
    """Return SSH config for the running Podman Machine."""
    out = subprocess.check_output([podman_bin(), "machine", "inspect"], text=True)
    info = json.loads(out)[0]
    ssh = info["SSHConfig"]
    return {
        "port": str(ssh["Port"]),
        "key": ssh["IdentityPath"],
        "user": ssh["RemoteUsername"],
    }


def _lima_shell_inner_cmd(connection: str, podman_args: list[str]) -> list[str]:
    """Build `limactl shell <conn> -- sh -c 'sudo podman ARGS'`."""
    inner_cmd = "sudo podman " + " ".join(podman_args)
    return ["limactl", "shell", connection, "--", "sh", "-c", inner_cmd]


def _podman_machine_inner_cmd(podman_args: list[str]) -> list[str]:
    """Build an ssh command that runs `sudo podman ARGS` inside the Podman Machine."""
    ssh = _get_podman_machine_ssh()
    inner_cmd = "sudo podman " + " ".join(podman_args)
    return [
        "ssh",
        "-p",
        ssh["port"],
        "-i",
        ssh["key"],
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "LogLevel=QUIET",
        f"{ssh['user']}@127.0.0.1",
        inner_cmd,
    ]


# ── Podman volume primitives ──────────────────────────────────────────────────


def _inject_root_tar_entry(tar_path: str) -> None:
    """Append a root '.' directory entry to a plain tar archive if missing.

    podman volume export omits the root directory entry from the tar, so
    podman volume import recreates the volume with a root owned by root:root
    regardless of what the container image originally set.  We append a '.'
    entry whose uid/gid/mode is inferred from the first directory already in
    the archive, making import restore the correct ownership for any engine.

    This runs in O(header reads) time — it only reads tar headers to check for
    an existing root entry and find the reference directory, then appends a
    single 512-byte header block.  The multi-GB payload is never read.
    """
    import tarfile
    import time

    with tarfile.open(tar_path, "r") as tf:
        ref: tarfile.TarInfo | None = None
        for m in tf:
            if m.name in (".", "./"):
                return  # root entry already present; nothing to do
            if ref is None and m.isdir():
                ref = m
        if ref is None:
            tf.members  # ensure list populated
            ref = tf.members[0] if tf.members else None
        if ref is None:
            return  # empty archive

    root = tarfile.TarInfo(".")
    root.type = tarfile.DIRTYPE
    root.mode = 0o755
    root.uid = ref.uid
    root.gid = ref.gid
    root.uname = ref.uname or ""
    root.gname = ref.gname or ""
    root.mtime = int(time.time())

    with tarfile.open(tar_path, "a") as tf:
        tf.addfile(root)


def podman_volume_export(volume: str, tar_path: Union[str, Path]) -> None:
    """Export the contents of a named volume to a tar archive.

    After export, injects a root '.' directory entry so that podman volume
    import restores the correct ownership on the volume root directory.
    """
    conn = get_connection()
    abs_path = str(Path(tar_path).expanduser().resolve())
    if not _volume_uses_ssh_workaround():
        subprocess.run(
            cli_base(conn) + ["volume", "export", volume, "-o", abs_path],
            check=True,
        )
        _inject_root_tar_entry(abs_path)
        return
    if _conn_is_lima_qemu(conn):
        cmd = _lima_shell_inner_cmd(_lima_vm_name(conn), ["volume", "export", volume])
        with open(abs_path, "wb") as fout:
            subprocess.run(cmd, stdout=fout, check=True)
        _inject_root_tar_entry(abs_path)
        return
    cmd = _podman_machine_inner_cmd(["volume", "export", "--output", abs_path, volume])
    subprocess.run(cmd, check=True)
    _inject_root_tar_entry(abs_path)


def podman_volume_import(volume: str, tar_path: Union[str, Path]) -> None:
    """Create the volume (if absent) and import contents from a tar archive."""
    conn = get_connection()
    abs_path = str(Path(tar_path).expanduser().resolve())
    subprocess.run(
        cli_base(conn) + ["volume", "create", volume],
        capture_output=True,
    )
    if not _volume_uses_ssh_workaround():
        subprocess.run(
            cli_base(conn) + ["volume", "import", volume, abs_path],
            check=True,
        )
        return
    if _conn_is_lima_qemu(conn):
        cmd = _lima_shell_inner_cmd(
            _lima_vm_name(conn), ["volume", "import", volume, "-"]
        )
        with open(abs_path, "rb") as fin:
            subprocess.run(cmd, stdin=fin, check=True)
        return
    cmd = _podman_machine_inner_cmd(["volume", "import", volume, abs_path])
    subprocess.run(cmd, check=True)


def podman_volume_rm(volume: str) -> None:
    """Remove a named volume; silently ignores 'not found'."""
    import docker
    from forgedb.container.client import client

    try:
        client(get_connection()).volumes.get(volume).remove()
    except (docker.errors.NotFound, docker.errors.DockerException):
        pass


# ── Sidecar ───────────────────────────────────────────────────────────────────


def write_snapshot_sidecar(snap_path: Path, conn_blob: dict, engine: str) -> None:
    """Write (or overwrite) the .meta.json sidecar for an existing snapshot.

    Stores the full credential blob so that ``try_restore()`` can seed all
    credentials (dba + lfc users + catalog) without running configure() first.
    """
    sidecar = snap_path.with_suffix(".meta.json")
    sidecar.write_text(
        json.dumps(
            {
                "dba_password": conn_blob.get("dba", {}).get("password", ""),
                "engine": engine,
                "credentials": conn_blob,
            }
        )
    )


def save_volume_snapshot(
    vol: str,
    snap_path: Path,
    conn_blob: dict,
    engine: str,
    stop_fn: "Callable[[], None] | None" = None,
    start_fn: "Callable[[], None] | None" = None,
) -> None:
    """Export *vol* to *snap_path* and write a companion .meta.json sidecar.

    If *stop_fn* / *start_fn* are provided the container is stopped before
    the export and restarted afterwards (required for DB2 and MongoDB).
    """
    if stop_fn:
        stop_fn()
    podman_volume_export(vol, snap_path)
    if start_fn:
        start_fn()
    write_snapshot_sidecar(snap_path, conn_blob, engine)


# ── Container volume utilities ────────────────────────────────────────────────


def get_container_volume(container: str, fallback: str = "") -> str:
    """Return the name of the first named volume mounted by *container*.

    Uses the Docker SDK so it works on all runtimes (native, Lima, Podman
    Machine).  Returns *fallback* (default ``""``) if the container is not
    found or has no named volumes.
    """
    import docker
    from forgedb.container.client import client

    try:
        info = client(get_connection()).containers.get(container)
        for m in info.attrs.get("Mounts", []):
            if m.get("Type") == "volume" and m.get("Name"):
                return m["Name"]
    except (docker.errors.NotFound, docker.errors.DockerException, Exception):
        pass
    return fallback


def list_image_volumes(container: str) -> list[str]:
    """Return all image-tagged volumes for *container* (names with __ fields)."""
    import docker
    from forgedb.container.client import client

    prefix = f"{container}__"
    try:
        return [
            v.name
            for v in client(get_connection()).volumes.list()
            if v.name.startswith(prefix)
        ]
    except (docker.errors.DockerException, Exception):
        return []


# ── High-level entry points ───────────────────────────────────────────────────


def try_restore(
    vol: str,
    service_short: str,
    versions_key: str,
    default_admin: str,
    image: str,
    ver_major: str,
    source: str,
    scope: str,
    container: str,
    admin_pw: str,
    instance_id: str = "",
    post_volume_import: "Callable[[str], None] | None" = None,
) -> str:
    """Restore a volume snapshot if a compatible one exists.

    Looks for a snapshot whose db_version matches the image's actual engine
    version (not the image hash).  If found:
      1. Imports the volume from the tar archive.
      2. Calls post_volume_import(vol) if provided (e.g. Oracle .create_lck removal).
      3. Seeds credentials from the .meta.json sidecar into lsec so the engine
         receives the password that was in force when the snapshot was taken.

    Returns the (possibly updated) admin_pw.  Returns the original value
    unchanged when no snapshot is found (fresh DBCA / init path).
    """
    from forgedb.core.paths import VOL_SNAPSHOT_DIR
    from forgedb.container.images import inspect_image_arch, inspect_image_version
    from forgedb.core import local_secrets as lsec
    from forgedb.core import versions

    arch = inspect_image_arch(image) or "amd64"
    db_ver = inspect_image_version(image)
    src_name = versions.get_source(versions_key, source).name

    snap: Path | None = None
    if VOL_SNAPSHOT_DIR.exists() and db_ver:
        exact = VOL_SNAPSHOT_DIR / vol_snapshot_name(
            service_short,
            ver_major,
            src_name,
            arch,
            db_ver,
        )
        if exact.exists():
            snap = exact

    if not snap:
        return admin_pw

    print(f"    [volume]  restoring from snapshot: {snap.name}")
    podman_volume_import(vol, snap)
    if post_volume_import:
        post_volume_import(vol)

    sidecar = snap.with_suffix(".meta.json")
    if sidecar.exists():
        meta = json.loads(sidecar.read_text())
        creds = meta.get("credentials")
        if creds:
            key = instance_id or container
            lsec.write(scope, key, creds)
            admin_pw = lsec.get_dba_password(scope, key)
            print("    [volume]  restored credentials from snapshot sidecar")
        elif meta.get("dba_password"):
            key = instance_id or container
            lsec.set_dba_password(scope, key, default_admin, meta["dba_password"])
            admin_pw = meta["dba_password"]
            print("    [volume]  restored DBA password from snapshot sidecar")

    return admin_pw


def autosave(
    operator: "EngineOperator",
    profile: "EngineProfile",
    container: str,
    conn_blob: dict,
    version: str,
    use_gvenzl: bool,
) -> None:
    """Save a volume snapshot + sidecar if no snapshot exists for this engine/version.

    Skipped when a compatible snapshot already exists — the test --rebuild
    path may have saved one already.  Called from setup() only when the
    caller passes save_snapshot=True (opt-in; disabled by default).
    """
    from forgedb.core.paths import VOL_SNAPSHOT_DIR
    from forgedb.container.images import inspect_image_arch, inspect_image_version
    from forgedb.container.exec import podman_stop, podman_start
    from forgedb.core import versions

    src_str = operator.image_source(use_gvenzl)
    ver = versions.resolve_version(profile.versions_key, version, source=src_str)
    image = versions.get_image(profile.versions_key, version, source=src_str)
    arch = inspect_image_arch(image) or "amd64"
    src = versions.get_source(profile.versions_key, src_str).name
    db_ver = inspect_image_version(image)

    snap_name = vol_snapshot_name(profile.service_short, ver.major, src, arch, db_ver)
    glob_pat = vol_snapshot_glob(profile.service_short, ver.major, src, arch)
    if VOL_SNAPSHOT_DIR.exists():
        if db_ver and (VOL_SNAPSHOT_DIR / snap_name).exists():
            return  # exact db_version snapshot already present
        if not db_ver and sorted(VOL_SNAPSHOT_DIR.glob(glob_pat)):
            return  # fallback: any snapshot for this engine already present

    vol = get_container_volume(container)
    if not vol:
        return

    VOL_SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    snap_path = VOL_SNAPSHOT_DIR / snap_name
    print(f"    [volume]  auto-saving snapshot: {snap_name}")

    stop_before = profile.podman.get("stop_before_snapshot", False)
    save_volume_snapshot(
        vol,
        snap_path,
        conn_blob,
        profile.versions_key,
        stop_fn=(lambda: podman_stop(container)) if stop_before else None,
        start_fn=(lambda: podman_start(container)) if stop_before else None,
    )
    print(
        f"    [volume]  snapshot saved ({snap_path.stat().st_size // 1_048_576} MB)"
        f" → {snap_name}"
    )

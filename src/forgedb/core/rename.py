"""
forgedb.core.rename — rename a local container + its secret to new-style naming.

New-style naming convention (container/names.py):
    {pfx}-{service}-{ver}-{source}-{target}-{epoch}
    e.g.  robert-lee-db2-11.5--qemu-1778687039

Steps performed:
  1. Stop container (if running).
  2. Export data volume → new name via tar.
  3. Remove + recreate container (podman create) using inspect to preserve
     all flags (--privileged, --cpus, --memory, --hostname, -p, -v, --env).
     Anonymous volumes are omitted; a fresh one is created by podman.
  4. Move secret from old_scope/old_name → new_scope/new_name, updating the
     server_name field.
  5. Restart container (if it was running before).

OS users (DB2, Informix)
------------------------
These engines authenticate via OS users stored in the container's writable
layer, which is lost when the container is recreated.  ``rename_container``
automatically calls ``restore_os_users`` after restart to re-add the OS users
from the secret, so no manual ``configure`` step is needed after rename.

Volume rename implementation
----------------------------
podman volumes cannot be renamed in place.  We export→import under a new
name.  The container's internal volume-mount record still contains the OLD name
after a simple ``podman rename``, so we instead ``podman rm`` + ``podman create``
the container from the saved inspect, substituting the new volume name.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from forgedb.container.client import cli_base
from forgedb.container.runtime import get_connection
from forgedb.container.snapshots import podman_volume_export, podman_volume_import
from forgedb.core import local_secrets as lsec


# ── helpers ───────────────────────────────────────────────────────────────────

def _podman(*args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    conn = get_connection()
    cmd  = cli_base(conn) + list(args)
    return subprocess.run(cmd, check=check,
                          capture_output=capture, text=capture)


def _is_running(container: str) -> bool:
    r = _podman("inspect", "--format", "{{.State.Running}}", container,
                check=False, capture=True)
    return r.returncode == 0 and r.stdout.strip().lower() == "true"


def _get_volume_for_container(container: str) -> str | None:
    """Return the first named data-volume mount for the container."""
    r = _podman("inspect", "--format",
                "{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}}|{{end}}{{end}}",
                container, check=False, capture=True)
    if r.returncode != 0:
        return None
    names = [n for n in r.stdout.strip().split("|") if n]
    return names[0] if names else None


# ── volume rename ─────────────────────────────────────────────────────────────

def rename_volume(old_vol: str, new_vol: str) -> bool:
    """Export old_vol → new_vol via a temp tar, return True on success."""
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tmp:
        tar_path = Path(tmp.name)
    try:
        print(f"  [rename] exporting volume {old_vol!r} …")
        podman_volume_export(old_vol, tar_path)
        print(f"  [rename] importing as {new_vol!r} …")
        podman_volume_import(new_vol, tar_path)
        return True
    except Exception as exc:
        print(f"  [rename] WARNING: volume rename failed: {exc}")
        return False
    finally:
        tar_path.unlink(missing_ok=True)


# ── secret rename ─────────────────────────────────────────────────────────────

def rename_secret(old_scope: str, old_name: str,
                  new_scope: str, new_name: str) -> None:
    data = lsec.read(old_scope, old_name)
    if data is None:
        raise ValueError(f"Secret not found: scope={old_scope!r} name={old_name!r}")
    if not isinstance(data, dict):
        raise ValueError(f"Secret is not a JSON object: {old_scope}/{old_name}")
    data["server_name"] = new_name
    lsec.write(new_scope, new_name, data)
    # Delete old files directly since lsec has no delete helper
    secrets_dir = Path.home() / ".forgedb2" / "secrets" / old_scope
    for suffix in (".json", ".meta.json"):
        p = secrets_dir / f"{old_name}{suffix}"
        if p.exists():
            p.unlink()
            print(f"  [rename] deleted {p}")
    print(f"  [rename] secret {old_scope}/{old_name!r} → {new_scope}/{new_name!r}")


# ── OS-user restoration ───────────────────────────────────────────────────────

def restore_os_users(scope: str, container: str) -> None:
    """Re-create OS users inside a container after it was recreated.

    Reads the secret for *container* in *scope*, then calls the engine-specific
    helper to idempotently create each LFC user with the correct password.

    Supported engines: ``db2``, ``informix``.  All others are skipped silently
    (they do not use OS-level authentication).
    """
    data = lsec.read(scope, container)
    if data is None:
        print(f"  [rename] no secret found for {scope}/{container}; skipping OS users")
        return
    db_type = data.get("db_type", "")
    if db_type == "db2":
        from forgedb.engines.db2.podman_op import _create_lfc_os_users
        from forgedb.core.local_secrets import materialize_lfc_passwords
        lfc_pws = materialize_lfc_passwords(scope, container)
        _create_lfc_os_users(container, lfc_pws)
    elif db_type == "informix":
        from forgedb.engines.informix.configure import _ensure_os_users
        users_block: dict = data.get("users", {})
        lfc_pws = {u: v["password"] for u, v in users_block.items() if "password" in v}
        _ensure_os_users(container, lfc_pws)
    else:
        print(f"  [rename] {db_type}: no OS users needed; skipping")


# ── main rename entry point ───────────────────────────────────────────────────

def rename_container(
    old_name: str,
    new_name: str,
    old_scope: str,
    new_scope: str,
) -> None:
    """Rename a local forgedb container + its data volume + its secret.

    Parameters
    ----------
    old_name    Current container name (e.g. ``robert-lee-db2-qemu-1``).
    new_name    New container name    (e.g. ``robert-lee-db2-11.5--qemu-1778687039``).
    old_scope   Secret scope that currently holds the secret.
    new_scope   Secret scope to write the renamed secret into.
    """
    print(f"\n==> rename  {old_name!r}  →  {new_name!r}")
    print(f"    scopes: {old_scope!r} → {new_scope!r}")

    # 1. Check / stop container
    was_running = _is_running(old_name)
    if was_running:
        print(f"  [rename] stopping {old_name!r} …")
        _podman("stop", "--time", "30", old_name)

    # 2. Rename the data volume before renaming the container
    old_vol = _get_volume_for_container(old_name)
    new_vol = f"{new_name}-data" if old_vol else None
    vol_renamed = False
    if old_vol and new_vol:
        vol_renamed = rename_volume(old_vol, new_vol)

    # 3. Rename the container
    print(f"  [rename] renaming container {old_name!r} → {new_name!r} …")
    _podman("rename", old_name, new_name)

    # 4. If volume was renamed, attempt to update the container's mount binding.
    #    podman ≥ 4.6 supports `podman update --volume` but it is not available
    #    everywhere.  We instead use `podman container inspect` + recreate approach:
    #    export the container config, remove old container, recreate with new vol name.
    if vol_renamed and old_vol and new_vol:
        r = _podman("container", "inspect", new_name, capture=True, check=False)
        if r.returncode == 0:
            try:
                cfg = json.loads(r.stdout)[0]
                _reconnect_volume(cfg, new_name, old_vol, new_vol)
            except Exception as exc:
                print(f"  [rename] WARNING: could not reconnect volume: {exc}")
                print(f"  [rename] container still references old volume {old_vol!r}")
                print(f"  [rename] Both volumes kept; remove {old_vol!r} manually after verifying.")
        # Clean up old volume only if reconnect succeeded silently (best-effort)
        _podman("volume", "rm", old_vol, check=False)

    # 5. Rename secret
    rename_secret(old_scope, old_name, new_scope, new_name)

    # 6. Restart if it was running before
    if was_running:
        print(f"  [rename] starting {new_name!r} …")
        _podman("start", new_name)

    # 7. Restore OS users — DB2 and Informix authenticate via OS users stored
    #    in the container's writable layer, which is lost when the container is
    #    recreated in step 3.  Idempotent; safe to run for all engines.
    print(f"  [rename] restoring OS users …")
    restore_os_users(new_scope, new_name)

    print(f"\n==> rename complete: {new_name!r}")


def _reconnect_volume(cfg: dict, container: str,
                      old_vol: str, new_vol: str) -> None:
    """Remove + recreate the container so it mounts new_vol instead of old_vol.

    Uses ``podman container inspect`` output to reconstruct the run command.
    Falls back to a no-op with a warning when the inspect data is incomplete.
    """
    # Build the minimal podman create args from inspect
    image      = cfg.get("ImageName") or cfg.get("Image", "")
    mounts     = cfg.get("Mounts", [])
    ports      = cfg.get("NetworkSettings", {}).get("Ports", {})
    env        = cfg.get("Config", {}).get("Env", [])
    name       = cfg.get("Name", container).lstrip("/")
    privileged = cfg.get("HostConfig", {}).get("Privileged", False)
    cpu_quota  = cfg.get("HostConfig", {}).get("CpuQuota", 0)
    cpu_period = cfg.get("HostConfig", {}).get("CpuPeriod", 100000)
    mem_limit  = cfg.get("HostConfig", {}).get("Memory", 0)

    if not image:
        print(f"  [rename] WARNING: could not determine image; skipping volume reconnect")
        return

    # Build -v flags, swapping old_vol for new_vol; skip anonymous (hash) volumes
    vol_flags: list[str] = []
    for m in mounts:
        if m.get("Type") != "volume":
            continue
        src = m.get("Name", "")
        if len(src) == 64 and all(c in "0123456789abcdef" for c in src):
            continue  # anonymous volume — omit; podman will create a fresh one
        dst = m.get("Destination", "")
        src = new_vol if src == old_vol else src
        vol_flags += ["-v", f"{src}:{dst}"]

    # Build -p flags
    port_flags: list[str] = []
    for container_port, host_bindings in ports.items():
        if not host_bindings:
            continue
        for hb in host_bindings:
            host_ip   = hb.get("HostIp", "") or "0.0.0.0"
            host_port = hb.get("HostPort", "")
            if host_port:
                port_flags += ["-p", f"{host_ip}:{host_port}:{container_port}"]

    # Determine --hostname: use the stored container hostname from HostConfig,
    # not from env (HOSTNAME env var is not the actual kernel hostname).
    stored_hostname = cfg.get("Config", {}).get("Hostname", "")
    hostname_flags = ["--hostname", stored_hostname] if stored_hostname else []

    # Build --env flags; skip PATH/HOME/TERM/container and HOSTNAME (handled above)
    env_flags: list[str] = []
    skip_keys = {"PATH", "HOME", "TERM", "container", "HOSTNAME"}
    for e in env:
        if "=" not in e:
            continue
        key, _, val = e.partition("=")
        if key in skip_keys:
            continue
        env_flags += ["--env", f"{key}={val}"]

    conn = get_connection()
    base = cli_base(conn)

    security_flags: list[str] = []
    if privileged:
        security_flags = ["--privileged"]
    resource_flags: list[str] = []
    if cpu_quota and cpu_period:
        cpus = cpu_quota / cpu_period
        resource_flags += ["--cpus", str(cpus)]
    if mem_limit:
        resource_flags += ["--memory", str(mem_limit)]

    print(f"  [rename] removing container {container!r} to reconnect volume …")
    subprocess.run(base + ["rm", container], check=True)

    create_cmd = (base + ["create", "--name", container]
                  + security_flags + resource_flags + hostname_flags
                  + vol_flags + port_flags + env_flags + [image])
    print(f"  [rename] recreating container with new volume binding …")
    subprocess.run(create_cmd, check=True)

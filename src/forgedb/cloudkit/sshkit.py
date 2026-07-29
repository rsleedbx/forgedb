"""SSH command execution for VM reachability checks."""
from __future__ import annotations

import subprocess
from pathlib import Path


def ssh_base(host: str, user: str, key_path: str = "") -> list[str]:
    """Build the fixed ssh(1) prefix used for forgedb VM probes."""
    cmd = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
    ]
    if key_path:
        cmd += ["-i", str(Path(key_path).expanduser())]
    cmd.append(f"{user}@{host}")
    return cmd


def run(
    host: str,
    user: str,
    remote_cmd: str,
    *,
    key_path: str = "",
    timeout: int = 30,
) -> str:
    """Run *remote_cmd* on *host*; return stdout. Raises RuntimeError on failure."""
    full = ssh_base(host, user, key_path) + [remote_cmd]
    try:
        r = subprocess.run(full, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"ssh timed out after {timeout}s") from exc
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "").strip()
        raise RuntimeError(f"ssh failed ({r.returncode}): {err}")
    return r.stdout

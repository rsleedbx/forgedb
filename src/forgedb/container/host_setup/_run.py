"""Typed contract + invocation for the Podman host-setup playbook.

run_playbook() is the single boundary crossing between forgedb (Python) and
Ansible: a HostSpec (connection) plus a frozen vars dataclass go in, an exit
code comes back. Nothing structured returns; nothing here creates or deletes
cloud resources or sets up databases.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from forgedb.container.hosts import HostSpec

_PLAYBOOK_DIR = Path(__file__).parent


@dataclass(frozen=True)
class PodmanHostVars:
    """Typed contract for the variables podman.yml consumes.

    Fields map 1:1 to the playbook's `vars`; adding or removing one is a single
    typed change, not a silent dict key.
    """

    rootful: bool = True
    uid: int = 1000
    skip_install: bool = False     # only enable the socket; skip the apt/dnf install

    def to_extra_vars(self) -> dict:
        return asdict(self)


def _inventory(host: HostSpec) -> dict:
    """Build a one-host Ansible inventory from a HostSpec.ssh endpoint."""
    ssh = host.ssh
    return {
        "all": {
            "hosts": {
                "target": {
                    "ansible_host": ssh["host"],
                    "ansible_port": int(ssh.get("port", 22)),
                    "ansible_user": ssh.get("user", ""),
                    "ansible_ssh_private_key_file": ssh.get("key_path", ""),
                    "ansible_ssh_common_args": "-o StrictHostKeyChecking=no",
                    "ansible_python_interpreter": "auto_silent",
                }
            }
        }
    }


def run_playbook(playbook: str, host: HostSpec, vars: PodmanHostVars) -> None:
    """Run *playbook* against *host* with *vars*. Raise on non-zero exit.

    The only boundary crossing: two typed values out, an exit code back.
    """
    playbook_path = _PLAYBOOK_DIR / playbook
    if not playbook_path.exists():
        raise FileNotFoundError(f"playbook not found: {playbook_path}")
    inv = _inventory(host)
    with tempfile.TemporaryDirectory() as td:
        inv_path = Path(td) / "inventory.json"
        var_path = Path(td) / "extra_vars.json"
        inv_path.write_text(json.dumps(inv))
        var_path.write_text(json.dumps(vars.to_extra_vars()))
        cmd = [
            "ansible-playbook",
            "-i", str(inv_path),
            "--extra-vars", f"@{var_path}",
            str(playbook_path),
        ]
        proc = subprocess.run(cmd)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ansible-playbook {playbook} failed (exit {proc.returncode}) "
            f"on host {host.ssh.get('host')!r}"
        )

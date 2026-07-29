"""
Run a shell script on an Azure VM via `az vm run-command invoke`.

Uses the az CLI as a subprocess because the ARM run-command async pattern is
non-standard - the CLI extracts the output message cleanly.
"""
from __future__ import annotations

import subprocess


def run_vm_command(
    resource_group: str,
    vm_name: str,
    script: str,
    label: str = "",
    check_marker: str = "",
) -> str:
    """Execute a shell script on a VM. Returns the combined stdout/stderr message.

    check_marker - if set, raise RuntimeError when the string is not in the output.
    """
    if label:
        print(f"==> {label}")
    result = subprocess.run(
        [
            "az", "vm", "run-command", "invoke",
            "--resource-group", resource_group,
            "--name", vm_name,
            "--command-id", "RunShellScript",
            "--scripts", script,
            "--query", "value[0].message",
            "--output", "tsv",
        ],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"az vm run-command failed on '{vm_name}': {result.stderr.strip()}"
        )
    msg = result.stdout.strip()
    if check_marker and check_marker not in msg:
        print(msg)
        raise RuntimeError(
            f"VM run-command on '{vm_name}': expected marker {check_marker!r} not found in output"
        )
    return msg

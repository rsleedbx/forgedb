"""forgedb.clouds.azure_vm - Azure VM provisioning helpers for database hosting.

Modules:
    vm.py          - vm_names, ensure_vm_base (public IP + NIC + VM)
    run_command.py - run_vm_command shim for az vm run-command invoke
    nsg.py         - NSG rule helpers + laptop firewall refresh
"""
from __future__ import annotations

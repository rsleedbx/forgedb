"""
SQL Server install + reconfigure routines for Azure VM.

install(cfg, names, ver, sa_pw)         -> None
reconfigure(cfg, names, sa_pw)          -> None  (re-run mssql-conf for not-running state)
reset_password(cfg, names, sa_pw)       -> None  (stop / mssql-conf / start)
"""
from __future__ import annotations

from forgedb.clouds.azure_vm.run_command import run_vm_command


def install(cfg, names, ver, sa_pw: str) -> None:
    label = f"SQL Server {ver.major}"
    channel = ver.apt_package
    run_vm_command(cfg.azure.resource_group, names.vm_name, f"""\
set -e
curl -fsSL https://packages.microsoft.com/keys/microsoft.asc | gpg --batch --yes --dearmor -o /usr/share/keyrings/microsoft-prod.gpg
echo 'deb [arch=amd64 signed-by=/usr/share/keyrings/microsoft-prod.gpg] https://packages.microsoft.com/ubuntu/22.04/{channel} jammy main' > /etc/apt/sources.list.d/mssql-server.list
apt-get update -qq
ACCEPT_EULA=Y apt-get install -y mssql-server
ACCEPT_EULA=Y MSSQL_SA_PASSWORD='{sa_pw}' MSSQL_PID=developer /opt/mssql/bin/mssql-conf -n setup
systemctl enable mssql-server
systemctl start mssql-server
echo '==> {label} install complete'
""", check_marker=f"{label} install complete")


def reconfigure(cfg, names, sa_pw: str) -> None:
    run_vm_command(cfg.azure.resource_group, names.vm_name, f"""\
systemctl stop mssql-server 2>/dev/null || true
sleep 3
ACCEPT_EULA=Y MSSQL_SA_PASSWORD='{sa_pw}' MSSQL_PID=developer /opt/mssql/bin/mssql-conf -n setup
systemctl daemon-reload
systemctl enable mssql-server
systemctl start mssql-server
echo '==> SQL Server reconfigured'
""", check_marker="SQL Server reconfigured")


def reset_password(cfg, names, sa_pw: str) -> None:
    run_vm_command(cfg.azure.resource_group, names.vm_name, f"""\
systemctl stop mssql-server 2>/dev/null || true
sleep 3
ACCEPT_EULA=Y MSSQL_SA_PASSWORD='{sa_pw}' MSSQL_PID=developer /opt/mssql/bin/mssql-conf -n setup
systemctl daemon-reload
systemctl start mssql-server
sleep 15
echo '==> SA password reset'
""", check_marker="SA password reset")

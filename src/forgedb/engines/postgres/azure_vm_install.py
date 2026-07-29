"""
PostgreSQL install + reconfigure routines for Azure VM.

install(cfg, names, ver, pg_pw)           -> None
reconfigure(cfg, names)                   -> None  (re-apply listen_addresses/wal_level/hba)
reconfigure_password(cfg, names, pg_pw)   -> None  (peer-auth password sync)
"""
from __future__ import annotations

from forgedb.clouds.azure_vm.run_command import run_vm_command


def install(cfg, names, ver, pg_pw: str) -> None:
    label = f"PostgreSQL {ver.major}"
    run_vm_command(cfg.azure.resource_group, names.vm_name, f"""\
set -e
apt-get update -qq
apt-get install -y gnupg curl
curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --batch --yes --dearmor -o /usr/share/keyrings/postgresql.gpg
echo 'deb [signed-by=/usr/share/keyrings/postgresql.gpg] https://apt.postgresql.org/pub/repos/apt jammy-pgdg main' > /etc/apt/sources.list.d/pgdg.list
apt-get update -qq
apt-get install -y {ver.apt_package}
systemctl enable postgresql
systemctl start postgresql
sudo -u postgres psql -c "ALTER USER postgres WITH PASSWORD '{pg_pw}';"
echo "listen_addresses = '*'" >> /etc/postgresql/{ver.major}/main/postgresql.conf
echo 'wal_level = logical' >> /etc/postgresql/{ver.major}/main/postgresql.conf
echo 'host all all 0.0.0.0/0 scram-sha-256' >> /etc/postgresql/{ver.major}/main/pg_hba.conf
systemctl restart postgresql
echo '==> {label} installed'
""", check_marker=f"{label} installed")


def reconfigure(cfg, names, port: int) -> None:
    run_vm_command(cfg.azure.resource_group, names.vm_name, f"""\
set -e
ufw allow {port}/tcp 2>/dev/null || true
CFG=$(ls /etc/postgresql/*/main/postgresql.conf | head -1)
HBA=$(ls /etc/postgresql/*/main/pg_hba.conf | head -1)
CHANGED=0
if ! grep -qE "^listen_addresses[[:space:]]*=[[:space:]]*'\\*'" "$CFG" 2>/dev/null; then
  sed -i "s/^#*listen_addresses.*/listen_addresses = '*'/" "$CFG" || echo "listen_addresses = '*'" >> "$CFG"
  CHANGED=1
fi
if ! grep -qE '^wal_level[[:space:]]*=[[:space:]]*logical' "$CFG" 2>/dev/null; then
  sed -i "s/^#*wal_level.*/wal_level = logical/" "$CFG" || echo 'wal_level = logical' >> "$CFG"
  CHANGED=1
fi
if ! grep -q 'host all all 0.0.0.0/0 scram-sha-256' "$HBA" 2>/dev/null; then
  echo 'host all all 0.0.0.0/0 scram-sha-256' >> "$HBA"
  CHANGED=1
fi
if [ "$CHANGED" -eq 1 ]; then
  systemctl restart postgresql
  echo '==> PostgreSQL reconfigured'
else
  echo '==> PostgreSQL already configured'
fi
""")


def reconfigure_password(cfg, names, pg_pw: str) -> None:
    run_vm_command(
        cfg.azure.resource_group, names.vm_name,
        f"sudo -u postgres psql -c \"ALTER USER postgres WITH PASSWORD '{pg_pw}';\"\n"
        "echo '==> postgres password synced'",
        check_marker="postgres password synced",
    )

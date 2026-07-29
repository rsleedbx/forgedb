"""
MySQL install + reconfigure routines for Azure VM.

install(cfg, names, ver, root_pw)            -> None
reconfigure_password(cfg, names, root_pw)    -> None  (password sync via debian-sys-maint)
"""
from __future__ import annotations

from forgedb.clouds.azure_vm.run_command import run_vm_command


def install(cfg, names, ver, root_pw: str) -> None:
    label = f"MySQL {ver.major}"
    apt_repo_setup = ""
    if ver.apt_repo:
        apt_repo_setup = (
            "apt-get install -y wget lsb-release gnupg\n"
            "wget -qO /tmp/mysql-apt.deb "
            "https://dev.mysql.com/get/mysql-apt-config_0.8.33-1_all.deb\n"
            "DEBIAN_FRONTEND=noninteractive dpkg -i /tmp/mysql-apt.deb\n"
            "apt-get update -qq\n"
        )
    run_vm_command(cfg.azure.resource_group, names.vm_name, f"""\
set -e
apt-get update -qq
{apt_repo_setup}DEBIAN_FRONTEND=noninteractive apt-get install -y {ver.apt_package}
systemctl enable mysql
systemctl start mysql
mysql -e "CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY '{root_pw}';"
mysql -e "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;"
mysql -e "FLUSH PRIVILEGES;"
sed -i 's/bind-address.*/bind-address = 0.0.0.0/' /etc/mysql/mysql.conf.d/mysqld.cnf
systemctl restart mysql
echo '==> {label} installed'
""", check_marker=f"{label} installed")


def reconfigure_password(cfg, names, root_pw: str) -> None:
    run_vm_command(cfg.azure.resource_group, names.vm_name, f"""\
set -e
mysql --defaults-file=/etc/mysql/debian.cnf <<'SQL'
CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY '{root_pw}';
ALTER  USER 'root'@'%' IDENTIFIED BY '{root_pw}';
GRANT  ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION;
FLUSH  PRIVILEGES;
SQL
echo '==> root@% password synced'
""", check_marker="root@% password synced")

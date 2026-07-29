"""
Generic Azure VM provider for MySQL / PostgreSQL / SQL Server.

VM provisioning (network/PIP/NIC/NSG/VM) is identical across engines.
Install + configuration is engine-specific and delegated to
forgedb.engines.<engine>.azure_vm_install.
"""
from __future__ import annotations

import time
from typing import Any

from forgedb.cloudkit import arm_client, delete_resource, poll_until
from forgedb.cloudkit.http import parse_extra_cidrs
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_azure_tags, remove_after_date
from forgedb.clouds.azure.arm import arm_api_version, ensure_resource_group, require_azure_cfg
from forgedb.clouds.azure_vm.run_command import run_vm_command
from forgedb.clouds.azure_vm.ssh import find_ssh_keypair
from forgedb.clouds.azure_vm.vm import VmNames, ensure_vm_base, vm_names
from forgedb.core import local_secrets as lsec, sizing, versions
from forgedb.core.names import CONVENTION, LFC_TEST_DB
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.engines.base import AzureVmInstallModule, EngineConfigureModule, EngineProfile, get_engine_configure, get_vm_install_module


def _probe(cfg, vm_name: str, service: str, engine: str) -> str:
    """Return RUNNING / INSTALLED_NOT_RUNNING / NOT_INSTALLED for the engine."""
    if engine == "sqlserver":
        script = f"""\
if systemctl is-active --quiet {service}; then
  echo RUNNING
elif dpkg -l mssql-server 2>/dev/null | grep -q '^ii'; then
  echo INSTALLED_NOT_RUNNING
else
  echo NOT_INSTALLED
fi
"""
    else:
        script = (
            f"systemctl is-active --quiet {service} && echo RUNNING "
            "|| echo NOT_INSTALLED"
        )
    return run_vm_command(
        cfg.azure.resource_group, vm_name, script,
        label=f"Checking install state on '{vm_name}'",
    )


def _ensure_dba_pw(scope: str, vm_name: str, vm_user: str, existing: str) -> str:
    """Return existing password or generate, save, and return a new one."""
    if existing:
        return existing
    return lsec.materialize_dba_password(scope, vm_name, vm_user)


def _handle_running(
    profile: EngineProfile, install_mod: AzureVmInstallModule, engine_mod: EngineConfigureModule,
    cfg: object, names: VmNames, port: int,
    scope: str, vm_user: str, dba_pw: str,
) -> str:
    dba_pw = _ensure_dba_pw(scope, names.vm_name, vm_user, dba_pw)
    if profile.name == "postgres":
        install_mod.reconfigure(cfg, names, port)
    if not engine_mod.can_connect(names.public_fqdn, port, vm_user, dba_pw):
        print(f"==> {vm_user} password mismatch - syncing ...")
        if profile.name == "sqlserver":
            install_mod.reset_password(cfg, names, dba_pw)
            time.sleep(15)
        else:
            install_mod.reconfigure_password(cfg, names, dba_pw)
        if not engine_mod.can_connect(names.public_fqdn, port, vm_user, dba_pw):
            raise SystemExit(f"{vm_user} login still failing after sync on '{names.vm_name}'")
    print(f"==> {vm_user} password verified")
    return dba_pw


def _handle_installed_not_running(
    install_mod: AzureVmInstallModule, cfg: object, names: VmNames,
    scope: str, vm_user: str, dba_pw: str,
) -> str:
    dba_pw = _ensure_dba_pw(scope, names.vm_name, vm_user, dba_pw)
    install_mod.reconfigure(cfg, names, dba_pw)
    time.sleep(30)
    return dba_pw


def _handle_not_installed(
    profile: EngineProfile, install_mod: AzureVmInstallModule, cfg: object,
    names: VmNames, ver: object, scope: str, vm_user: str,
) -> str:
    dba_pw = lsec.materialize_dba_password(scope, names.vm_name, vm_user)
    install_mod.install(cfg, names, ver, dba_pw)
    if profile.name == "sqlserver":
        time.sleep(30)
    return dba_pw


def _wait_tcp(engine_mod: EngineConfigureModule, names: VmNames, port: int) -> None:
    try:
        poll_until(
            lambda: engine_mod.tcp_reachable(names.public_fqdn, port),
            lambda v: True if v else None,
            interval=10, timeout=180,
            label=f"TCP {names.public_fqdn}:{port}",
        )
    except TimeoutError:
        raise SystemExit(
            f"\n[ERROR] TCP {names.public_fqdn}:{port} unreachable after 3 min.\n"
            f"  Check NSG rule Allow-{port}-My-IP and VM status."
        ) from None


def _conf_kwargs(
    profile: EngineProfile, names: VmNames, vm_admin_pw: str,
    engine_opts: dict[str, Any],
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "configure_host": names.public_fqdn,
        "vm_fqdn_public": names.public_fqdn,
        "vm_name": names.vm_name,
        "vm_admin_password": vm_admin_pw,
    }
    if profile.name == "sqlserver":
        kwargs.update(mode=engine_opts.get("mode", "CT"), platform="azure")
    return kwargs


def setup(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    size: str = "lowest",
    cpu: int = 0,
    ram_gb: int = 0,
    version: str = "lts",
    additional_cidrs: str = "",
    **engine_opts: Any,
) -> dict:
    require_azure_cfg(cfg)
    recipe = profile.require_recipe("azure_vm", "Azure VM")
    port = profile.default_port

    spec = sizing.resolve(size, cloud="azure", db_type=profile.versions_key,
                          cpu=cpu, ram_gb=ram_gb)
    ver = versions.resolve_version(profile.versions_key, version,
                                   deployment="linux_amd64")
    scope = resolve_local_scope(cfg)

    install_mod = get_vm_install_module(profile.name)
    engine_mod  = get_engine_configure(profile.name)

    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        s = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        names: VmNames = vm_names(s.arm, recipe["vm_short"], cfg.azure.location, epoch)

        dba_pw       = lsec.get_dba_password(scope, names.vm_name) or ""
        # Azure Linux VM passwords are capped at 72 chars (PAM limit).
        vm_admin_pw  = (state.get(f"{epoch}/vm_admin_password") or "")[:72]
        vm_user      = recipe["vm_user"]
        db_name      = recipe.get("default_db", LFC_TEST_DB)
        state.put_spec(epoch, service=recipe["vm_short"],
                       dba_user=vm_user, server_name=names.vm_name,
                       db_name=db_name, port=str(port))

        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        tags = build_azure_tags(cfg, name=names.vm_name, ttl_days=ttl_days)
        remove_after = remove_after_date(ttl_days)
        ssh_pubkey, _ssh_privkey = find_ssh_keypair()

        with arm_client() as arm:
            ensure_resource_group(arm, cfg.azure.subscription_id,
                                  cfg.azure.resource_group, cfg.azure.location,
                                  tags=tags)
            if not vm_admin_pw:
                # Azure Linux VM passwords are capped at 72 chars (PAM limit).
                vm_admin_pw = gen_password()[:72]
                state.put(f"{epoch}/vm_admin_password", vm_admin_pw)
            ensure_vm_base(
                arm, cfg.azure, cfg.app, s.vnet, names, port, vm_admin_pw,
                vm_size=sizing.azure_vm_size(spec),
                data_disk=sizing.azure_vm_disk(spec),
                extra_cidrs=parse_extra_cidrs(additional_cidrs),
                subnet_name=s.vm_subnet,
                ssh_public_key=ssh_pubkey,
                tags=tags,
            )

        probe = _probe(cfg, names.vm_name, recipe["service_name"], profile.name)
        state_str = next(
            (x for x in ("RUNNING", "INSTALLED_NOT_RUNNING", "NOT_INSTALLED")
             if x in probe), "",
        )
        if not state_str:
            raise SystemExit(
                f"install-state probe returned empty output - VM '{names.vm_name}' may be unreachable"
            )

        if state_str == "RUNNING":
            dba_pw = _handle_running(
                profile, install_mod, engine_mod, cfg, names, port, scope, vm_user, dba_pw,
            )
        elif state_str == "INSTALLED_NOT_RUNNING":
            dba_pw = _handle_installed_not_running(
                install_mod, cfg, names, scope, vm_user, dba_pw,
            )
        else:
            dba_pw = _handle_not_installed(
                profile, install_mod, cfg, names, ver, scope, vm_user,
            )

        _wait_tcp(engine_mod, names, port)

        if profile.name == "sqlserver" and not engine_mod.can_connect(
            names.public_fqdn, port, vm_user, dba_pw,
        ):
            install_mod.reset_password(cfg, names, dba_pw)
            time.sleep(15)

        conn_blob = profile.configure(
            scope, names.internal_dns, port, vm_user, dba_pw, db_name,
            names.vm_name, "vm", "azure", cfg.azure.location,
            **({"remove_after": remove_after} if remove_after else {}),
            **_conf_kwargs(profile, names, vm_admin_pw, dict(engine_opts)),
        )
        lsec.set_dba_password(scope, names.vm_name, vm_user, dba_pw)
        lsec.write(scope, names.vm_name, conn_blob)

    lsec.print_done()
    print(f"    public FQDN:  {names.public_fqdn}")
    print(f"    internal DNS: {names.internal_dns}  (PNG routing)")
    print(f"    port:         {port}")
    print(
        f"    size={size}  vm={sizing.azure_vm_size(spec)}  cpu={spec.cpu}  "
        f"ram={spec.ram_gb}GB  disk={spec.disk_sku}"
    )
    print(f"    version={ver.major}")
    lsec.print_push_hint(scope, names.vm_name)
    return conn_blob


def teardown(profile: EngineProfile, cfg: object, epoch_pin: str = "",
             delete_secret: bool = False) -> None:
    recipe = profile.require_recipe("azure_vm", "Azure VM")
    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        s = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        names: VmNames = vm_names(s.arm, recipe["vm_short"], cfg.azure.location, epoch)

    with arm_client() as arm:
        base = (f"/subscriptions/{cfg.azure.subscription_id}"
                f"/resourceGroups/{cfg.azure.resource_group}/providers")
        v_pip = arm_api_version("Microsoft.Network/publicIPAddresses", arm)
        v_nic = arm_api_version("Microsoft.Network/networkInterfaces", arm)
        v_comp = arm_api_version("Microsoft.Compute/virtualMachines", arm)
        net = f"{base}/Microsoft.Network"
        comp = f"{base}/Microsoft.Compute"
        delete_resource(arm, f"{comp}/virtualMachines/{names.vm_name}",
                        label=f"VM '{names.vm_name}'", params=v_comp)
        delete_resource(arm, f"{net}/networkInterfaces/{names.nic_name}",
                        label=f"NIC '{names.nic_name}'", params=v_nic)
        delete_resource(arm, f"{net}/publicIPAddresses/{names.pip_name}",
                        label=f"public IP '{names.pip_name}'", params=v_pip)
    lsec.teardown_hints(
        resolve_local_scope(cfg), names.vm_name, delete_secret=delete_secret,
    )

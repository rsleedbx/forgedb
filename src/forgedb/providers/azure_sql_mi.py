"""
Azure SQL Managed Instance (Microsoft.Sql/managedInstances) provider.

Single-engine (SQL Server) so this provider is concrete rather than generic.

Caveat: first MI in a new VNet subnet takes 4-6 hours; subsequent ones 30-60 min.
"""
from __future__ import annotations

import time
from typing import Any

from forgedb.cloudkit import ResourcePlan, arm_client, done_when, ensure, poll_until
from forgedb.cloudkit.http import get_or_none, log_create, parse_extra_cidrs, raise_for_body
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_azure_tags, remove_after_date
from forgedb.clouds.azure.arm import arm_api_version, ensure_resource_group, require_azure_cfg
from forgedb.clouds.azure.network import ensure_mi_subnet
from forgedb.cloudkit.http import my_public_ip
from forgedb.core import history, local_secrets as lsec, sizing, versions
from forgedb.core.cloud_ctx import azure_cloud_ctx, azure_ctx
from forgedb.core.names import CONVENTION
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.engines.base import EngineProfile

_ADMIN = "sqladmin"
_PUBLIC_PORT = 3342
_MI_SUBNET_CIDR = "10.10.200.0/27"  # default; override via app.mi_subnet_cidr


def _public_host(fqdn: str) -> str:
    """Convert private FQDN to the public endpoint FQDN."""
    name, rest = fqdn.split(".", 1)
    return f"{name}.public.{rest}"


def _ensure_nsg_port_3342(
    arm, mi_subnet_url: str, v_net: dict, cidr_24: str,
    extra_cidrs: list[str] | None = None,
) -> None:
    """Allow port 3342 from the developer /24 and any extra CIDRs in one NSG rule.

    Uses sourceAddressPrefixes (array) when extra_cidrs are present so all
    sources are expressed in a single rule rather than one rule per source.
    """
    subnet = raise_for_body(arm.get(mi_subnet_url, params=v_net)).json()
    nsg_id = subnet.get("properties", {}).get("networkSecurityGroup", {}).get("id")
    if not nsg_id:
        print("==> MI subnet NSG not yet attached - skipping port 3342 rule (add manually if needed)")
        return

    rule_name = "forgedb-public-data-endpoint"
    rule_url = f"{nsg_id}/securityRules/{rule_name}"
    v_nsg = arm_api_version("Microsoft.Network/networkSecurityGroups", arm)
    all_cidrs = [cidr_24] + list(extra_cidrs or [])

    existing = get_or_none(arm, rule_url, params=v_nsg)
    if existing:
        props = existing.get("properties", {})
        # Rule may use singular or plural field depending on how it was created.
        existing_sources = set(
            props.get("sourceAddressPrefixes")
            or ([props.get("sourceAddressPrefix")] if props.get("sourceAddressPrefix") else [])
        )
        if existing_sources == set(all_cidrs):
            print(f"==> NSG rule '{rule_name}' (port 3342) already current - skipping")
            return

    body_props: dict = {
        "priority": 1100, "protocol": "Tcp",
        "sourcePortRange": "*", "destinationPortRange": "3342",
        "destinationAddressPrefix": "*", "access": "Allow", "direction": "Inbound",
    }
    if len(all_cidrs) == 1:
        body_props["sourceAddressPrefix"] = all_cidrs[0]
    else:
        body_props["sourceAddressPrefixes"] = all_cidrs

    _nsg_mi_body = {"properties": body_props}
    log_create("PUT", rule_url, _nsg_mi_body)
    raise_for_body(arm.put(rule_url, params=v_nsg, json=_nsg_mi_body))
    print(f"==> NSG rule '{rule_name}': {all_cidrs} -> port 3342")


def setup(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    size: str = "lowest",
    cpu: int = 0,
    ram_gb: int = 0,
    storage_gb: int = 0,
    version: str = "lts",
    env: str = "dev",
    mode: str = "CT",
    mi_subnet_cidr: str = "",
    additional_cidrs: str = "",
    **_: Any,
) -> dict:
    require_azure_cfg(cfg)
    spec = sizing.resolve(size, cloud="azure", db_type="sqlserver",
                          cpu=cpu, ram_gb=ram_gb, storage_gb=storage_gb)
    mi_sku = sizing.resolve_sku("azure", "sqlserver-mi", spec)
    ver = versions.resolve_version("sqlserver", version, deployment="azure_sql_mi")
    scope = resolve_local_scope(cfg)
    # CIDR resolution: explicit arg > cloudkit app.mi_subnet_cidr > hardcoded default
    mi_subnet_cidr = (
        mi_subnet_cidr
        or getattr(cfg.app, "mi_subnet_cidr", "") or ""  # type: ignore[union-attr]
        or _MI_SUBNET_CIDR
    )

    from forgedb.engines.sqlserver.configure import can_connect, tcp_reachable

    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        s = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        n = CONVENTION.db_names(pfx, "mssql-mi", cfg.azure.location, epoch)

        sub = cfg.azure.subscription_id
        rg = cfg.azure.resource_group
        base = f"/subscriptions/{sub}/resourceGroups/{rg}/providers"
        net = f"{base}/Microsoft.Network"
        mi_url = f"{base}/Microsoft.Sql/managedInstances/{n.server}"

        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        tags = build_azure_tags(cfg, name=n.server, ttl_days=ttl_days)

        admin_pw = lsec.materialize_dba_password(scope, n.server, _ADMIN)
        state.put_spec(epoch, service="mssql-mi", dba_user=_ADMIN, server_name=n.server,
                       db_name=n.db, port=str(_PUBLIC_PORT))

        origin = {"scope": scope, "cloud": "azure", "engine": "sqlserver-mi",
                  "instance": n.server}
        params = {
            "in_size": size, "in_version": version, "in_env": env,
            "in_cpu": cpu, "in_ram_gb": ram_gb, "in_storage_gb": storage_gb,
            "cpu": mi_sku["vcores"], "ram_gb": spec.ram_gb,
            "storage_gb": mi_sku["storage_gb"],
            "sku_name": mi_sku["sku_name"], "vcores": mi_sku["vcores"],
            "version": ver.major, "mode": mode,
            "subscription_id": sub, "resource_group": rg,
            "location": cfg.azure.location,
        }
        with history.begin_update(history.Op.PROVISION_DATABASE, origin, params=params):
            plan = ResourcePlan(destroy=False)

            with arm_client() as arm:
                ensure_resource_group(arm, cfg.azure.subscription_id,
                                      cfg.azure.resource_group, cfg.azure.location,
                                      tags=tags)
                v_mi = arm_api_version("Microsoft.Sql/managedInstances", arm)
                v_net = arm_api_version("Microsoft.Network/virtualNetworks", arm)

                vnet_url = f"{net}/virtualNetworks/{s.vnet}"
                ensure(arm, vnet_url,
                       {"location": cfg.azure.location,
                        "properties": {"addressSpace": {"addressPrefixes": ["10.10.0.0/16"]}}},
                       label=f"VNet '{s.vnet}'", params=v_net)
                poll_until(
                    lambda: arm.get(vnet_url, params=v_net).raise_for_status().json(),
                    done_when("properties.provisioningState", "Succeeded"),
                    label=f"VNet '{s.vnet}'",
                    progress_fn=lambda j: j.get("properties", {}).get("provisioningState", ""),
                )

                mi_subnet_url = f"{vnet_url}/subnets/{s.mi_subnet}"
                subnet_id = ensure_mi_subnet(
                    arm, vnet_url=vnet_url,
                    subnet_name=s.mi_subnet, cidr=mi_subnet_cidr,
                    location=cfg.azure.location, params=v_net,
                )

                existing_mi = get_or_none(arm, mi_url, params=v_mi)
                if existing_mi and existing_mi.get(
                    "properties", {},
                ).get("provisioningState") == "Succeeded":
                    print(f"==> Managed Instance '{n.server}' already provisioned - skipping create")
                    mi = existing_mi
                else:
                    print(
                        f"==> Creating Managed Instance '{n.server}' "
                        f"({mi_sku['vcores']} vCores GP_Gen5, {mi_sku['storage_gb']} GB)\n"
                        "    First MI in subnet: 4-6 hours. Existing infra: 30-60 min.\n"
                        "    Waiting ..."
                    )
                    _mi_body = {
                        "location": cfg.azure.location,
                        "sku": {"name": mi_sku["sku_name"], "tier": "GeneralPurpose"},
                        "properties": {
                            "administratorLogin": _ADMIN,
                            "administratorLoginPassword": admin_pw,
                            "subnetId": subnet_id,
                            "vCores": mi_sku["vcores"],
                            "storageSizeInGB": mi_sku["storage_gb"],
                            "licenseType": "LicenseIncluded",
                            "collation": "SQL_Latin1_General_CP1_CI_AS",
                            "publicDataEndpointEnabled": True,
                            "minimalTlsVersion": "1.2",
                        },
                    }
                    log_create("PUT", mi_url, _mi_body)
                    raise_for_body(arm.put(mi_url, params=v_mi, json=_mi_body))
                    lsec.set_dba_password(scope, n.server, _ADMIN, admin_pw)

                    mi = poll_until(
                        lambda: raise_for_body(arm.get(mi_url, params=v_mi)).json(),
                        done_when(
                            "properties.provisioningState", "Succeeded",
                            failure=["Failed", "Canceled"],
                            error_msg_fn=lambda j: (
                                f"Managed Instance provisioning {j.get('properties',{}).get('provisioningState','Failed')} "
                                f"(state={j.get('properties',{}).get('state','')}). "
                                f"Run: az sql mi show -n {n.server} -g {rg} --query properties"
                            ),
                        ),
                        interval=60, timeout=21600,
                        label=f"Managed Instance '{n.server}'",
                        progress_fn=lambda j: j.get("properties", {}).get("provisioningState", ""),
                    )

                ip = my_public_ip()
                parts = ip.split(".")
                cidr_24 = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                _ensure_nsg_port_3342(
                    arm, mi_subnet_url, v_net, cidr_24,
                    extra_cidrs=parse_extra_cidrs(additional_cidrs),
                )

                private_fqdn = mi["properties"]["fullyQualifiedDomainName"]
                public_host = _public_host(private_fqdn)
                lsec.set_dba_password(scope, n.server, _ADMIN, admin_pw)
                state.put_spec(epoch, service="mssql-mi", dba_user=_ADMIN, host_fqdn=public_host)

                try:
                    poll_until(
                        lambda: tcp_reachable(public_host, _PUBLIC_PORT),
                        lambda v: True if v else None,
                        interval=15, timeout=300,
                        label=f"TCP {public_host}:{_PUBLIC_PORT}",
                    )
                except TimeoutError:
                    raise SystemExit(
                        f"\n[ERROR] TCP {public_host}:{_PUBLIC_PORT} unreachable after 5 min.\n"
                        f"  Check: NSG rule for port 3342 from {cidr_24},\n"
                        "  publicDataEndpointEnabled=true on the MI, and route table configuration."
                    ) from None

                if admin_pw and not can_connect(public_host, _PUBLIC_PORT, _ADMIN, admin_pw):
                    admin_pw = gen_password()
                    print("==> Resetting admin password ...")
                    raise_for_body(arm.patch(mi_url, params=v_mi, json={
                        "properties": {"administratorLoginPassword": admin_pw},
                    }))
                    time.sleep(60)
                    lsec.set_dba_password(scope, n.server, _ADMIN, admin_pw)

                conn_blob = profile.configure(
                    scope, public_host, _PUBLIC_PORT, _ADMIN, admin_pw, n.db,
                    n.server, "public", "azure", cfg.azure.location,
                    mode=mode, platform="azure",
                    cloud_ctx=azure_cloud_ctx(cfg),
                    service="mssql-mi",
                )
                lsec.write(scope, n.server, conn_blob)

    lsec.print_done(host=public_host, port=_PUBLIC_PORT)
    print(
        f"    size={size}  vcores={mi_sku['vcores']}  storage={mi_sku['storage_gb']}GB  "
        f"version={ver.major}  env={env}  mode={mode}"
    )
    lsec.print_push_hint(scope, n.server)
    return conn_blob


def teardown(profile: EngineProfile, cfg: object, epoch_pin: str = "",
             delete_secret: bool = False) -> None:
    require_azure_cfg(cfg)
    scope = resolve_local_scope(cfg)
    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        _server = state.get("mssql-mi/server_name")
        ctx = azure_ctx(lsec.read(scope, _server) if _server else None, cfg)
        n = CONVENTION.db_names(pfx, "mssql-mi", ctx.location, epoch)

    sub = ctx.subscription_id
    rg = ctx.resource_group
    base = f"/subscriptions/{sub}/resourceGroups/{rg}/providers"
    mi_url = f"{base}/Microsoft.Sql/managedInstances/{n.server}"

    with arm_client() as arm:
        v_mi = arm_api_version("Microsoft.Sql/managedInstances", arm)

        existing = get_or_none(arm, mi_url, params=v_mi)
        if not existing:
            print(f"==> Managed Instance '{n.server}' not found - already deleted")
        else:
            print(f"==> Deleting Managed Instance '{n.server}' (~30-60 min) ...")
            arm.delete(mi_url, params=v_mi).raise_for_status()
            poll_until(
                lambda: get_or_none(arm, mi_url, params=v_mi),
                lambda j: True if j is None else None,
                interval=30, timeout=7200,
                label=f"deleting '{n.server}'",
                progress_fn=lambda j: (
                    j.get("properties", {}).get("provisioningState", "deleting")
                    if j else "deleted"
                ),
            )
            print(f"==> Deleted Managed Instance '{n.server}'")

    lsec.teardown_hints(
        scope, n.server, done_msg="==> Teardown complete.",
        delete_secret=delete_secret,
    )


def reset_admin_password(cfg: object, server_name: str, new_pw: str) -> None:
    """Force-reset the ``sqladmin`` password via ARM PATCH on Azure SQL MI.

    Called by the password rotation flow when the stored admin password is
    unknown or stale.  Sleeps 60 s after the PATCH (MI takes time to propagate
    the new password internally before it accepts connections with it).
    """
    require_azure_cfg(cfg)
    from forgedb.core import local_secrets as lsec
    from forgedb.core.state import resolve_local_scope

    scope = resolve_local_scope(cfg)
    blob  = lsec.read(scope, server_name) or {}
    cloud = blob.get("cloud", {}) if isinstance(blob, dict) else {}
    sub   = cloud.get("subscription_id") or cfg.azure.subscription_id
    rg    = cloud.get("resource_group")  or cfg.azure.resource_group

    mi_url = (
        f"/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.Sql/managedInstances/{server_name}"
    )
    print(f"==> [rotate/azure-mi] PATCH administratorLoginPassword for '{server_name}' ...")
    with arm_client() as arm:
        v_mi = arm_api_version("Microsoft.Sql/managedInstances", arm)
        raise_for_body(arm.patch(mi_url, params=v_mi, json={
            "properties": {"administratorLoginPassword": new_pw},
        }))
    print("    waiting 60 s for MI to propagate new password ...")
    time.sleep(60)

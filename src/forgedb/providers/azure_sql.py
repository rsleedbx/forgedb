"""
Azure SQL Database (Microsoft.Sql/servers) provider.

Single-engine (SQL Server) so this provider is concrete rather than generic.
"""
from __future__ import annotations

import json
from typing import Any

from forgedb.cloudkit import (
    ResourcePlan,
    arm_client,
    done_when,
    ensure,
    poll_until,
)
from forgedb.cloudkit.http import parse_extra_cidrs
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_azure_tags, remove_after_date
from forgedb.clouds.azure.arm import arm_api_version, ensure_resource_group, refresh_laptop_firewall, require_azure_cfg
from forgedb.clouds.azure.network import (
    ensure_dns_a_record,
    ensure_private_endpoint,
    ensure_subnet,
)
from forgedb.core import history, local_secrets as lsec, sizing, versions
from forgedb.core.cloud_ctx import azure_cloud_ctx, azure_ctx
from forgedb.core.env_policy import azure_sql_env_db_props
from forgedb.core.names import CONVENTION
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.engines.base import EngineProfile

_DNS_ZONE = "privatelink.database.windows.net"
_ADMIN = "sqladmin"
_PORT = 1433


def setup(
    profile: EngineProfile,
    cfg: object,
    epoch_pin: str = "",
    size: str = "lowest",
    cpu: int = 0,
    ram_gb: int = 0,
    storage_gb: int = 0,
    sku_json: str = "",
    version: str = "lts",
    env: str = "dev",
    additional_cidrs: str = "",
    **engine_opts: Any,
) -> dict:
    require_azure_cfg(cfg)
    spec = sizing.resolve(size, cloud="azure", db_type="sqlserver",
                          cpu=cpu, ram_gb=ram_gb, storage_gb=storage_gb)
    sku = json.loads(sku_json) if sku_json else sizing.resolve_sku("azure", "sqlserver", spec)
    ver = versions.resolve_version("sqlserver", version, deployment="azure_sql")
    scope = resolve_local_scope(cfg)

    from forgedb.engines.sqlserver.configure import can_connect, tcp_reachable

    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        s = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        n = CONVENTION.db_names(pfx, profile.service_short, cfg.azure.location, epoch,
                                dns_suffix="database.windows.net")

        base = (f"/subscriptions/{cfg.azure.subscription_id}"
                f"/resourceGroups/{cfg.azure.resource_group}/providers")
        sql = f"{base}/Microsoft.Sql/servers/{n.server}"
        net = f"{base}/Microsoft.Network"
        dns = f"{net}/privateDnsZones/{_DNS_ZONE}"

        admin_pw = lsec.materialize_dba_password(scope, n.server, _ADMIN)
        state.put_spec(epoch, service=profile.service_short,
                       dba_user=_ADMIN, server_name=n.server,
                       db_name=n.db, port=str(_PORT))

        origin = {"scope": scope, "cloud": "azure", "engine": "sqlserver",
                  "instance": n.server}
        params = {
            "in_size": size, "in_version": version, "in_env": env,
            "in_cpu": cpu, "in_ram_gb": ram_gb, "in_storage_gb": storage_gb,
            "cpu": spec.cpu, "ram_gb": spec.ram_gb,
            "storage_gb": spec.storage_gb, "version": ver.major,
            "sku": sku.get("name") if isinstance(sku, dict) else str(sku),
            "subscription_id": cfg.azure.subscription_id,
            "resource_group": cfg.azure.resource_group,
            "location": cfg.azure.location,
        }
        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        tags = build_azure_tags(cfg, name=n.server, ttl_days=ttl_days)
        remove_after = remove_after_date(ttl_days)

        with history.begin_update(history.Op.PROVISION_DATABASE, origin, params=params):
            plan = ResourcePlan(destroy=False)

            with arm_client() as arm:
                ensure_resource_group(arm, cfg.azure.subscription_id,
                                      cfg.azure.resource_group, cfg.azure.location,
                                      tags=tags)
                v_sql = arm_api_version("Microsoft.Sql/servers", arm)
                v_net = arm_api_version("Microsoft.Network/virtualNetworks", arm)
                v_dns = arm_api_version("Microsoft.Network/privateDnsZones", arm)

                ensure(arm, f"{net}/virtualNetworks/{s.vnet}",
                       {"location": cfg.azure.location,
                        "properties": {"addressSpace": {"addressPrefixes": ["10.10.0.0/16"]}}},
                       label=f"VNet '{s.vnet}'", params=v_net)
                poll_until(
                    lambda: arm.get(f"{net}/virtualNetworks/{s.vnet}",
                                    params=v_net).raise_for_status().json(),
                    done_when("properties.provisioningState", "Succeeded"),
                    label=f"VNet '{s.vnet}' provisioning",
                    progress_fn=lambda j: j.get("properties", {}).get("provisioningState", ""),
                )

                pe_subnet_url = ensure_subnet(
                    arm, plan,
                    vnet_url=f"{net}/virtualNetworks/{s.vnet}",
                    subnet_name=n.pe_sub, cidr=cfg.app.sql_pe_subnet_cidr,
                    label=f"subnet '{n.pe_sub}'", params=v_net,
                )

                ensure(arm, dns, {"location": "global"},
                       label=f"DNS zone '{_DNS_ZONE}'", params=v_dns)
                vnet_id = arm.get(
                    f"{net}/virtualNetworks/{s.vnet}", params=v_net,
                ).raise_for_status().json()["id"]
                plan.ensure(
                    arm, f"{dns}/virtualNetworkLinks/{n.dns_link}",
                    {"location": "global",
                     "properties": {"virtualNetwork": {"id": vnet_id},
                                    "registrationEnabled": False}},
                    label=f"DNS link '{n.dns_link}'", params=v_dns,
                )

                plan.ensure(arm, sql, {
                    "location": cfg.azure.location,
                    "tags": tags,
                    "properties": {
                        "administratorLogin": _ADMIN,
                        "administratorLoginPassword": admin_pw,
                        "version": "12.0",
                        "publicNetworkAccess": "Enabled",
                    },
                }, label=f"SQL Server '{n.server}'", params=v_sql)
                lsec.set_dba_password(scope, n.server, _ADMIN, admin_pw)
                state.put_spec(epoch, service=profile.service_short, host_fqdn=n.sql_dns)

                fw_rule = f"{n.arm}-sql-my-ip-{epoch}"
                laptop_ip = refresh_laptop_firewall(
                    arm, f"{sql}/firewallRules/{fw_rule}",
                    label=f"firewall '{fw_rule}'", params=v_sql,
                    extra_cidrs=parse_extra_cidrs(additional_cidrs),
                )

                try:
                    poll_until(
                        lambda: tcp_reachable(n.sql_dns, _PORT),
                        lambda v: True if v else None,
                        interval=10, timeout=300, label=f"TCP {n.sql_dns}:{_PORT}",
                    )
                except TimeoutError:
                    raise SystemExit(
                        f"\n[ERROR] TCP {n.sql_dns}:{_PORT} unreachable after 5 min.\n"
                        f"  IP {laptop_ip} is confirmed in rule '{fw_rule}'.\n"
                        f"  Check: VNet routing, private endpoint, or DNS resolution."
                    ) from None

                if admin_pw and not can_connect(n.sql_dns, _PORT, _ADMIN, admin_pw):
                    admin_pw = gen_password()
                    print("==> Resetting admin password ...")
                    arm.patch(sql, params=v_sql, json={
                        "properties": {"administratorLoginPassword": admin_pw},
                    }).raise_for_status()
                    lsec.set_dba_password(scope, n.server, _ADMIN, admin_pw)

                db_url = f"{sql}/databases/{n.db}"
                plan.ensure(arm, db_url, {
                    "location": cfg.azure.location,
                    "sku": sku,
                    "properties": {
                        "collation": "SQL_Latin1_General_CP1_CI_AS",
                        "minCapacity": 0.5,
                        **azure_sql_env_db_props(env),
                    },
                }, label=f"database '{n.db}'", params=v_sql)

                conn_blob = profile.configure(
                    scope, n.sql_dns, _PORT, _ADMIN, admin_pw, n.db,
                    n.server, "private-endpoint", "azure", cfg.azure.location,
                    mode=engine_opts.get("mode", "CT"), platform="azure",
                    cloud_ctx=azure_cloud_ctx(cfg),
                    service=profile.service_short,
                    **({"remove_after": remove_after} if remove_after else {}),
                )
                lsec.write(scope, n.server, conn_blob)

                ensure_private_endpoint(
                    arm, plan,
                    pe_url=f"{net}/privateEndpoints/{n.pe_name}",
                    label=f"private endpoint '{n.pe_name}'",
                    location=cfg.azure.location,
                    server_url=sql, server_params=v_sql,
                    subnet_url=pe_subnet_url, subnet_params=v_net,
                    connection_name=f"{n.pe_name}-conn", group_id="sqlServer",
                    params=v_net,
                )
                ensure_dns_a_record(
                    arm, plan,
                    a_record_url=f"{dns}/A/{n.server}",
                    pe_url=f"{net}/privateEndpoints/{n.pe_name}",
                    label=f"DNS A record '{n.server}'",
                    v_net=v_net, v_dns=v_dns,
                )

    lsec.print_done(sql_dns=n.sql_dns, port=_PORT)
    print(
        f"    size={size}  cpu={spec.cpu}  ram={spec.ram_gb}GB  "
        f"storage={spec.storage_gb}GB  version={ver.major}  env={env}"
    )
    lsec.print_push_hint(scope, n.server)
    return conn_blob


def teardown(
    profile: EngineProfile, cfg: object, epoch_pin: str = "",
    delete_secret: bool = False,
) -> None:
    require_azure_cfg(cfg)
    scope = resolve_local_scope(cfg)
    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        s = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        _server = state.get(f"{profile.service_short}/server_name")
        ctx = azure_ctx(lsec.read(scope, _server) if _server else None, cfg)
        n = CONVENTION.db_names(pfx, profile.service_short, ctx.location, epoch,
                                dns_suffix="database.windows.net")

    base = (f"/subscriptions/{ctx.subscription_id}"
            f"/resourceGroups/{ctx.resource_group}/providers")
    sql = f"{base}/Microsoft.Sql/servers/{n.server}"
    net = f"{base}/Microsoft.Network"
    dns = f"{net}/privateDnsZones/{_DNS_ZONE}"

    plan = ResourcePlan(destroy=True)

    with arm_client() as arm:
        v_sql = arm_api_version("Microsoft.Sql/servers", arm)
        v_net = arm_api_version("Microsoft.Network/virtualNetworks", arm)
        v_dns = arm_api_version("Microsoft.Network/privateDnsZones", arm)

        pe_subnet_url = ensure_subnet(
            arm, plan,
            vnet_url=f"{net}/virtualNetworks/{s.vnet}",
            subnet_name=n.pe_sub, cidr=cfg.app.sql_pe_subnet_cidr,
            label=f"subnet '{n.pe_sub}'", params=v_net,
        )
        plan.ensure(arm, f"{dns}/virtualNetworkLinks/{n.dns_link}",
                    {"location": "global", "properties": {}},
                    label=f"DNS link '{n.dns_link}'", params=v_dns)
        plan.ensure(arm, sql, {}, label=f"SQL Server '{n.server}'", params=v_sql)
        plan.ensure(arm, f"{sql}/databases/{n.db}", {},
                    label=f"database '{n.db}'", params=v_sql)

        ensure_private_endpoint(
            arm, plan,
            pe_url=f"{net}/privateEndpoints/{n.pe_name}",
            label=f"private endpoint '{n.pe_name}'",
            location=ctx.location,
            server_url=sql, server_params=v_sql,
            subnet_url=pe_subnet_url, subnet_params=v_net,
            connection_name=f"{n.pe_name}-conn", group_id="sqlServer",
            params=v_net,
        )
        ensure_dns_a_record(
            arm, plan,
            a_record_url=f"{dns}/A/{n.server}",
            pe_url=f"{net}/privateEndpoints/{n.pe_name}",
            label=f"DNS A record '{n.server}'",
            v_net=v_net, v_dns=v_dns,
        )
        plan.destroy()

    lsec.teardown_hints(scope, n.server, delete_secret=delete_secret)


def reset_admin_password(cfg: object, server_name: str, new_pw: str) -> None:
    """Force-reset the ``sqladmin`` password via ARM PATCH on Azure SQL Database.

    Called by the password rotation flow when the stored admin password is
    unknown or stale.  The ARM PATCH is near-synchronous (no long poll needed).
    """
    require_azure_cfg(cfg)
    from forgedb.core import local_secrets as lsec
    from forgedb.core.state import resolve_local_scope

    scope = resolve_local_scope(cfg)
    blob  = lsec.read(scope, server_name) or {}
    cloud = blob.get("cloud", {}) if isinstance(blob, dict) else {}
    sub   = cloud.get("subscription_id") or cfg.azure.subscription_id
    rg    = cloud.get("resource_group")  or cfg.azure.resource_group

    sql = (
        f"/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/Microsoft.Sql/servers/{server_name}"
    )
    print(f"==> [rotate/azure-sql] PATCH administratorLoginPassword for '{server_name}' ...")
    with arm_client() as arm:
        v_sql = arm_api_version("Microsoft.Sql/servers", arm)
        arm.patch(sql, params=v_sql, json={
            "properties": {"administratorLoginPassword": new_pw},
        }).raise_for_status()

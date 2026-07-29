"""
Generic Azure Flexible Server provider driven by EngineProfile.azure_flex.

Supports MySQL and PostgreSQL Flexible Server. Reads:

    resource_type, pe_group_id, dns_zone, dns_suffix,
    pe_subnet_cidr_attr, db_body, params_field ("currentValue" | "value"),
    params_str, params_int_min, live_wal_level_check, configure_args.

Shared infrastructure (VNet, DNS zone) is never deleted on individual DB teardown.
"""
from __future__ import annotations

import json
import time
from typing import Any

from forgedb.cloudkit import (
    ResourcePlan,
    arm_client,
    done_when,
    ensure,
    list_all,
    patch_resource,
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
from forgedb.core.env_policy import azure_flexible_env_props
from forgedb.core.names import CONVENTION
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.engines.base import EngineConfigureModule, EngineProfile


def _wal_level_logical(host: str, port: int, admin: str, admin_pw: str) -> bool:
    """Returns True when wal_level=logical is active. PostgreSQL-only."""
    import psycopg2  # type: ignore[import-untyped]
    from forgedb.dbkit import DBAPIPool

    pool = DBAPIPool(
        creator=lambda: psycopg2.connect(
            host=host, port=port, user=admin, password=admin_pw,
            dbname="postgres", sslmode="require", gssencmode="disable",
        ),
        pool_size=1,
    )
    try:
        with pool.connection() as conn:
            cur = conn.cursor()
            cur.execute("SHOW wal_level")
            return cur.fetchone()[0] == "logical"
    finally:
        pool.dispose()


def _apply_server_params(
    arm: Any, server: str, recipe: dict, cur: dict[str, str], v_srv: dict,
) -> bool:
    """Patch string and int-min params on the Flexible Server; return True if any changed."""
    changed = False
    for param, want in recipe["params_str"].items():
        if cur.get(param) != want:
            _patch_with_busy_retry(arm, f"{server}/configurations/{param}",
                                   {"properties": {"value": want, "source": "user-override"}},
                                   label=f"{param}={want}", params=v_srv)
            changed = True
    for param, min_val in recipe.get("params_int_min", {}).items():
        if int(cur.get(param, 0)) < int(min_val):
            _patch_with_busy_retry(arm, f"{server}/configurations/{param}",
                                   {"properties": {"value": str(min_val), "source": "user-override"}},
                                   label=f"{param}={min_val}", params=v_srv)
            changed = True
    for lib in recipe.get("params_preload_append", []):
        existing = cur.get("shared_preload_libraries", "")
        libs = [s.strip() for s in existing.split(",") if s.strip()]
        if lib not in libs:
            libs.append(lib)
            new_val = ",".join(libs)
            _patch_with_busy_retry(
                arm, f"{server}/configurations/shared_preload_libraries",
                {"properties": {"value": new_val, "source": "user-override"}},
                label=f"shared_preload_libraries+={lib}", params=v_srv,
            )
            changed = True
    return changed


def _patch_with_busy_retry(arm: Any, url: str, body: dict, *, label: str, params: dict) -> None:
    """PATCH a Flexible Server configuration with retry on 'server is busy' responses.

    Azure PostgreSQL (and MySQL) Flexible Server may return
    'Cannot complete operation while server ... is busy processing another operation'
    immediately after the server transitions to Ready.  Retry with backoff.
    """
    max_attempts = 5
    for attempt in range(1, max_attempts + 1):
        try:
            patch_resource(arm, url, body, label=label, params=params)
            return
        except RuntimeError as exc:
            msg = str(exc)
            if "busy processing another operation" not in msg:
                raise
            if attempt == max_attempts:
                raise
            wait = 30 * attempt
            print(f"    [retry {attempt}/{max_attempts - 1}] server busy — waiting {wait}s ...")
            time.sleep(wait)


def _restart_server_if_needed(
    arm: Any, server: str, profile: Any, n: Any,
    recipe: dict, changed: bool, v_srv: dict,
) -> None:
    """Restart the Flexible Server after a config change (unless live WAL check is used)."""
    if not changed or recipe.get("live_wal_level_check"):
        return
    print(f"==> Restarting {profile.display_name} to apply parameters ...")
    arm.post(f"{server}/restart", params=v_srv).raise_for_status()
    poll_until(
        lambda: arm.get(server, params=v_srv).raise_for_status().json(),
        done_when("properties.state", "Ready"), timeout=1200,
        label=f"{profile.display_name} restart '{n.server}'",
        progress_fn=lambda j: j.get("properties", {}).get("state", ""),
    )


def _wait_tcp_or_exit(engine_mod: EngineConfigureModule, n: Any, port: int, laptop_ip: str, fw_rule: str) -> None:
    """Poll for TCP reachability; raise SystemExit with a helpful message on timeout."""
    try:
        poll_until(
            lambda: engine_mod.tcp_reachable(n.sql_dns, port),
            lambda v: True if v else None,
            interval=10, timeout=600, label=f"TCP {n.sql_dns}:{port}",
        )
    except TimeoutError:
        raise SystemExit(
            f"\n[ERROR] TCP {n.sql_dns}:{port} unreachable after 10 min.\n"
            f"  IP {laptop_ip} is confirmed in rule '{fw_rule}'.\n"
            f"  Check: VNet routing, private endpoint, or DNS resolution."
        ) from None


def _apply_wal_level_restart_if_needed(
    arm: Any, server: str, recipe: dict, n: Any,
    admin: str, admin_pw: str, port: int, v_srv: dict,
) -> None:
    """Restart PostgreSQL to activate wal_level=logical when not yet effective."""
    if not recipe.get("live_wal_level_check"):
        return
    if _wal_level_logical(n.sql_dns, port, admin, admin_pw):
        return
    print("==> Restarting PostgreSQL to apply wal_level=logical ...")
    arm.post(f"{server}/restart", params=v_srv).raise_for_status()
    time.sleep(20)
    poll_until(
        lambda: arm.get(server, params=v_srv).raise_for_status().json(),
        done_when("properties.state", "Ready"), timeout=1200,
        label=f"PostgreSQL restart '{n.server}'",
        progress_fn=lambda j: j.get("properties", {}).get("state", ""),
    )


def _reset_admin_pw_if_needed(
    arm: Any, server: str, profile: Any, n: Any, engine_mod: EngineConfigureModule,
    admin: str, admin_pw: str, port: int, scope: str, v_srv: dict,
) -> str:
    """Reset the admin password if the current one no longer works; return the active password."""
    if not admin_pw or engine_mod.can_connect(n.sql_dns, port, admin, admin_pw):
        return admin_pw
    admin_pw = gen_password()
    print("==> Resetting admin password ...")
    patch_resource(
        arm, server,
        {"properties": {"administratorLoginPassword": admin_pw}},
        label="admin password reset", params=v_srv,
    )
    poll_until(
        lambda: arm.get(server, params=v_srv).raise_for_status().json(),
        done_when("properties.state", "Ready"), timeout=1200,
        label=f"{profile.display_name} password reset '{n.server}'",
        progress_fn=lambda j: j.get("properties", {}).get("state", ""),
    )
    lsec.set_dba_password(scope, n.server, admin, admin_pw)
    return admin_pw


def _load_azure_flex_ctx(
    profile: EngineProfile, cfg: object, epoch_pin: str, dns_suffix: str,
) -> tuple[str, Any, Any, Any]:
    """Resolve scope + state + shared_names + naming context for teardown/stop/start."""
    scope = resolve_local_scope(cfg)
    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        s = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        _server = state.get(f"{profile.service_short}/server_name")
        ctx = azure_ctx(lsec.read(scope, _server) if _server else None, cfg)
        n = CONVENTION.db_names(pfx, profile.service_short, ctx.location, epoch,
                                dns_suffix=dns_suffix)
    return scope, s, n, ctx


def _deep_merge(base: dict, override: dict) -> None:
    """Recursively merge *override* into *base* in-place (override wins on conflicts)."""
    for k, v in override.items():
        if k in base and isinstance(base[k], dict) and isinstance(v, dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v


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
    create_json: str = "",
    additional_cidrs: str = "",
    **engine_opts: Any,
) -> dict:
    require_azure_cfg(cfg)
    recipe = profile.require_recipe("azure_flex", "Azure Flexible Server")
    admin = profile.default_admin
    port = profile.default_port

    flex_min = sizing.azure_flex_min(profile.versions_key)

    spec = sizing.resolve(size, cloud="azure", db_type=profile.versions_key,
                          cpu=cpu, ram_gb=ram_gb, storage_gb=storage_gb)
    # Clamp spec to Azure-imposed minimums before SKU lookup.  Constraints live
    # in sizing._AZURE_FLEX_MIN — one place to update when Azure changes them.
    if spec.ram_gb < flex_min["ram_gb"]:
        from dataclasses import replace as _dc_replace
        spec = _dc_replace(spec, ram_gb=flex_min["ram_gb"])
    sku = json.loads(sku_json) if sku_json else sizing.resolve_sku("azure", profile.versions_key, spec)
    ver = versions.resolve_version(profile.versions_key, version, deployment="azure_flex")
    scope = resolve_local_scope(cfg)

    from forgedb.engines.base import get_engine_configure
    engine_mod = get_engine_configure(profile.name)

    with open_state(cfg, cloud="azure") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        s = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        n = CONVENTION.db_names(pfx, profile.service_short, cfg.azure.location, epoch,
                                dns_suffix=recipe["dns_suffix"])

        base = (f"/subscriptions/{cfg.azure.subscription_id}/"
                f"resourceGroups/{cfg.azure.resource_group}/providers")
        server = f"{base}/{recipe['resource_type']}/{n.server}"
        net = f"{base}/Microsoft.Network"
        dns = f"{net}/privateDnsZones/{recipe['dns_zone']}"

        admin_pw = lsec.materialize_dba_password(scope, n.server, admin)
        state.put_spec(epoch, service=profile.service_short,
                       dba_user=admin, server_name=n.server,
                       db_name=n.db, port=str(port))

        origin = {"scope": scope, "cloud": "azure", "engine": profile.name,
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
                v_srv = arm_api_version(recipe["resource_type"], arm)
                v_net = arm_api_version("Microsoft.Network/virtualNetworks", arm)
                v_dns = arm_api_version("Microsoft.Network/privateDnsZones", arm)

                # VNet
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

                # PE subnet
                pe_subnet_url = ensure_subnet(
                    arm, plan,
                    vnet_url=f"{net}/virtualNetworks/{s.vnet}",
                    subnet_name=n.pe_sub,
                    cidr=getattr(cfg.app, recipe["pe_subnet_cidr_attr"]),
                    label=f"subnet '{n.pe_sub}'", params=v_net,
                )

                # Private DNS zone + VNet link
                ensure(arm, dns, {"location": "global"},
                       label=f"DNS zone '{recipe['dns_zone']}'", params=v_dns)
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

                # Flexible Server
                env_p = azure_flexible_env_props(env)
                env_p["backup"]["backupRetentionDays"] = max(
                    env_p["backup"]["backupRetentionDays"],
                    flex_min["backup_retention_days"],
                )
                server_body: dict = {
                    "location": cfg.azure.location,
                    "tags": tags,
                    "sku": sku,
                    "properties": {
                        "administratorLogin": admin,
                        "administratorLoginPassword": admin_pw,
                        "version": ver.arm_value,
                        "storage": {"storageSizeGB": max(spec.storage_gb, flex_min["storage_gb"]),
                                    "storageAutogrow": env_p.pop("storageAutogrow")},
                        "network": {"publicNetworkAccess": "Enabled"},
                        **env_p,
                    },
                }
                if create_json:
                    import json as _json
                    _deep_merge(server_body, _json.loads(create_json))
                    print(f"==> Applying create_json override: {list(_json.loads(create_json).keys())}")
                plan.ensure(arm, server, server_body,
                            label=f"{profile.display_name} server '{n.server}'",
                            params=v_srv)

                lsec.set_dba_password(scope, n.server, admin, admin_pw)
                state.put_spec(epoch, service=profile.service_short, host_fqdn=n.sql_dns)

                # Firewall: laptop IP + any extra CIDRs from DB_FIREWALL_CIDRS
                # Databricks serverless egress CIDR is NOT hardcoded here — it is
                # region- and workspace-specific.  Add it via DB_FIREWALL_CIDRS or
                # --additional-cidrs, discoverable from your workspace's NCC egress config.
                fw_rule = f"{n.arm}-{profile.service_short}-my-ip-{epoch}"
                laptop_ip = refresh_laptop_firewall(
                    arm, f"{server}/firewallRules/{fw_rule}",
                    label=f"firewall '{fw_rule}'", params=v_srv,
                    extra_cidrs=parse_extra_cidrs(additional_cidrs),
                )

                # Configurations
                field = recipe["params_field"]
                cur = {p["name"]: p["properties"][field].lower()
                       for p in list_all(arm, f"{server}/configurations", params=v_srv)}
                changed = _apply_server_params(arm, server, recipe, cur, v_srv)
                _restart_server_if_needed(arm, server, profile, n, recipe, changed, v_srv)

                _wait_tcp_or_exit(engine_mod, n, port, laptop_ip, fw_rule)
                _apply_wal_level_restart_if_needed(
                    arm, server, recipe, n, admin, admin_pw, port, v_srv,
                )
                admin_pw = _reset_admin_pw_if_needed(
                    arm, server, profile, n, engine_mod, admin, admin_pw, port, scope, v_srv,
                )

                # Database
                plan.ensure(
                    arm, f"{server}/databases/{n.db}",
                    recipe.get("db_body") or {},
                    label=f"database '{n.db}'", get_retry_budget_s=600, params=v_srv,
                )

                # Configure for LFC
                conf_args = dict(recipe.get("configure_args", {}))
                conf_args.update(engine_opts)
                conn_blob = profile.configure(
                    scope, n.sql_dns, port, admin, admin_pw, n.db,
                    n.server, conf_args.pop("access_type", "private-endpoint"),
                    "azure", cfg.azure.location,
                    cloud_ctx=azure_cloud_ctx(cfg),
                    service=profile.service_short,
                    **({"remove_after": remove_after} if remove_after else {}),
                    **conf_args,
                )
                lsec.write(scope, n.server, conn_blob)

                # Private endpoint + DNS A record
                ensure_private_endpoint(
                    arm, plan,
                    pe_url=f"{net}/privateEndpoints/{n.pe_name}",
                    label=f"private endpoint '{n.pe_name}'",
                    location=cfg.azure.location,
                    server_url=server, server_params=v_srv,
                    subnet_url=pe_subnet_url, subnet_params=v_net,
                    connection_name=f"{n.pe_name}-conn",
                    group_id=recipe["pe_group_id"],
                    params=v_net,
                )
                ensure_dns_a_record(
                    arm, plan,
                    a_record_url=f"{dns}/A/{n.server}",
                    pe_url=f"{net}/privateEndpoints/{n.pe_name}",
                    label=f"DNS A record '{n.server}'",
                    v_net=v_net, v_dns=v_dns,
                )

    lsec.print_done(sql_dns=n.sql_dns, port=port)
    print(
        f"    size={size}  cpu={spec.cpu}  ram={spec.ram_gb}GB  "
        f"storage={max(spec.storage_gb, flex_min['storage_gb'])}GB  version={ver.major}  env={env}"
    )
    lsec.print_push_hint(scope, n.server)
    return conn_blob


def teardown(
    profile: EngineProfile, cfg: object, epoch_pin: str = "",
    delete_secret: bool = False,
) -> None:
    require_azure_cfg(cfg)
    recipe = profile.require_recipe("azure_flex", "Azure Flexible Server")
    scope, s, n, ctx = _load_azure_flex_ctx(profile, cfg, epoch_pin, recipe["dns_suffix"])

    base = (f"/subscriptions/{ctx.subscription_id}/"
            f"resourceGroups/{ctx.resource_group}/providers")
    server = f"{base}/{recipe['resource_type']}/{n.server}"
    net = f"{base}/Microsoft.Network"
    dns = f"{net}/privateDnsZones/{recipe['dns_zone']}"

    plan = ResourcePlan(destroy=True)

    with arm_client() as arm:
        v_srv = arm_api_version(recipe["resource_type"], arm)
        v_net = arm_api_version("Microsoft.Network/virtualNetworks", arm)
        v_dns = arm_api_version("Microsoft.Network/privateDnsZones", arm)

        pe_subnet_url = ensure_subnet(
            arm, plan,
            vnet_url=f"{net}/virtualNetworks/{s.vnet}",
            subnet_name=n.pe_sub,
            cidr=getattr(cfg.app, recipe["pe_subnet_cidr_attr"]),
            label=f"subnet '{n.pe_sub}'", params=v_net,
        )
        plan.ensure(
            arm, f"{dns}/virtualNetworkLinks/{n.dns_link}",
            {"location": "global", "properties": {}},
            label=f"DNS link '{n.dns_link}'", params=v_dns,
        )
        plan.ensure(arm, server, {},
                    label=f"{profile.display_name} server '{n.server}'", params=v_srv)
        plan.ensure(arm, f"{server}/databases/{n.db}", {},
                    label=f"database '{n.db}'", params=v_srv)

        ensure_private_endpoint(
            arm, plan,
            pe_url=f"{net}/privateEndpoints/{n.pe_name}",
            label=f"private endpoint '{n.pe_name}'",
            location=ctx.location,
            server_url=server, server_params=v_srv,
            subnet_url=pe_subnet_url, subnet_params=v_net,
            connection_name=f"{n.pe_name}-conn",
            group_id=recipe["pe_group_id"],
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


def stop(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    recipe = profile.require_recipe("azure_flex", "Azure Flexible Server")
    _scope, _s, n, ctx = _load_azure_flex_ctx(profile, cfg, epoch_pin, recipe["dns_suffix"])
    base = (f"/subscriptions/{ctx.subscription_id}/"
            f"resourceGroups/{ctx.resource_group}/providers")
    server = f"{base}/{recipe['resource_type']}/{n.server}"
    with arm_client() as arm:
        v = arm_api_version(recipe["resource_type"], arm)
        arm.post(f"{server}/stop", params=v).raise_for_status()
    print(f"==> Stopping '{n.server}' (takes 1-3 min). Use --start to resume.")


def start(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    recipe = profile.require_recipe("azure_flex", "Azure Flexible Server")
    _scope, _s, n, ctx = _load_azure_flex_ctx(profile, cfg, epoch_pin, recipe["dns_suffix"])
    base = (f"/subscriptions/{ctx.subscription_id}/"
            f"resourceGroups/{ctx.resource_group}/providers")
    server = f"{base}/{recipe['resource_type']}/{n.server}"
    with arm_client() as arm:
        v = arm_api_version(recipe["resource_type"], arm)
        arm.post(f"{server}/start", params=v).raise_for_status()
    print(f"==> Starting '{n.server}' (takes 1-3 min) ...")


# ── Resource type mapping (service_short → Azure resource type) ───────────────

_FLEX_RESOURCE_TYPES: dict[str, str] = {
    "mysql":   "Microsoft.DBforMySQL/flexibleServers",
    "pg":      "Microsoft.DBforPostgreSQL/flexibleServers",
    "mariadb": "Microsoft.DBforMariaDB/servers",
}


def reset_admin_password(cfg: object, server_name: str, new_pw: str) -> None:
    """Force-reset admin password via ARM PATCH on the Flexible Server.

    The resource type (MySQL / PostgreSQL Flexible) is derived from the
    stored conn blob's ``service`` field.  Falls back to MySQL Flexible when
    the service cannot be determined.

    Called by the password rotation flow when the stored admin password is
    unknown or stale.  Blocks until the server reaches the ``Ready`` state.
    """
    require_azure_cfg(cfg)
    from forgedb.core import local_secrets as lsec
    from forgedb.core.state import resolve_local_scope

    scope = resolve_local_scope(cfg)
    blob  = lsec.read(scope, server_name) or {}
    service = blob.get("service", "") if isinstance(blob, dict) else ""
    cloud   = blob.get("cloud", {}) if isinstance(blob, dict) else {}
    sub     = cloud.get("subscription_id") or cfg.azure.subscription_id
    rg      = cloud.get("resource_group")  or cfg.azure.resource_group

    resource_type = _FLEX_RESOURCE_TYPES.get(
        service, "Microsoft.DBforMySQL/flexibleServers"
    )
    server_url = (
        f"/subscriptions/{sub}/resourceGroups/{rg}"
        f"/providers/{resource_type}/{server_name}"
    )
    print(f"==> [rotate/azure] PATCH administratorLoginPassword for '{server_name}' ...")
    with arm_client() as arm:
        v_srv = arm_api_version(resource_type, arm)
        patch_resource(
            arm, server_url,
            {"properties": {"administratorLoginPassword": new_pw}},
            label="admin password reset", params=v_srv,
        )
        poll_until(
            lambda: arm.get(server_url, params=v_srv).raise_for_status().json(),
            done_when("properties.state", "Ready"), timeout=1200,
            label=f"password reset '{server_name}'",
            progress_fn=lambda j: j.get("properties", {}).get("state", ""),
        )

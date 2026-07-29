"""
Generic GCP Cloud SQL provider driven by EngineProfile.gcp_cloud_sql.

Supports MySQL, PostgreSQL, SQL Server. Reads:

    database_version_template, port, data_disk_type,
    binary_log, pitr, database_flags, needs_root_password,
    needs_db_create, charset, collation, configure_args, can_connect_trust.
"""
from __future__ import annotations

from typing import Any

from forgedb.cloudkit import gcp_client
from forgedb.cloudkit.http import parse_extra_cidrs, raise_for_body
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_gcp_labels, remove_after_date
from forgedb.clouds.gcp.network import refresh_laptop_firewall_gcp
from forgedb.clouds.gcp.resolve import resolve_gcp_cfg
from forgedb.clouds.gcp.sql import (
    delete_gcp_instance,
    gcp_ensure_database,
    gcp_instance_get,
    gcp_instance_ready,
    gcp_instances_url,
    gcp_public_ip,
    gcp_upsert_user,
    poll_gcp_op,
    start_gcp_instance,
    stop_gcp_instance,
)
from forgedb.core import history, local_secrets as lsec, sizing, versions
from forgedb.core.cloud_ctx import gcp_ctx
from forgedb.core.env_policy import gcp_backup_cfg, gcp_deletion_protection, gcp_ssl_mode
from forgedb.core.names import CONVENTION
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.engines.base import EngineProfile


def _load_gcp_ctx(
    profile: EngineProfile, cfg: object, epoch_pin: str,
) -> tuple[str, Any, Any]:
    """Resolve scope + state + naming context for teardown/stop/start."""
    scope = resolve_local_scope(cfg)
    with open_state(cfg, cloud="gcp") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        _server = state.get(f"{profile.service_short}/server_name")
        ctx = gcp_ctx(lsec.read(scope, _server) if _server else None, cfg, state)
        n = CONVENTION.db_names(pfx, profile.service_short, ctx.region, epoch)
    return scope, n, ctx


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
    version: str = "lts",
    env: str = "dev",
    create_json: str = "",
    additional_cidrs: str = "",
    **engine_opts: Any,
) -> dict:
    recipe = profile.require_recipe("gcp_cloud_sql", "GCP Cloud SQL")
    admin = profile.default_admin
    port = recipe["port"]
    gcp_min = sizing.gcp_cloud_sql_min(profile.versions_key)

    spec = sizing.resolve(size, cloud="gcp", db_type=profile.versions_key,
                          cpu=cpu, ram_gb=ram_gb, storage_gb=storage_gb)
    ver = versions.resolve_version(profile.versions_key, version, deployment="gcp_cloud_sql")
    sku = sizing.resolve_sku("gcp", profile.versions_key, spec)
    scope = resolve_local_scope(cfg)

    from forgedb.engines.base import get_engine_configure
    engine_mod = get_engine_configure(profile.name)

    with open_state(cfg, cloud="gcp") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        project, region = resolve_gcp_cfg(cfg, state)
        state.put("infra/gcp_project", project)
        state.put("infra/gcp_region", region)
        n = CONVENTION.db_names(pfx, profile.service_short, region, epoch)
        shared = CONVENTION.shared_names(resolve_shared_prefix(cfg))
        instance_name = n.server

        origin = {"scope": scope, "cloud": "gcp", "engine": profile.name,
                  "instance": instance_name}
        params = {
            "in_size": size, "in_version": version, "in_env": env,
            "in_cpu": cpu, "in_ram_gb": ram_gb, "in_storage_gb": storage_gb,
            "cpu": spec.cpu, "ram_gb": spec.ram_gb,
            "storage_gb": max(spec.storage_gb, gcp_min["storage_gb"]),
            "tier": sku["tier"], "edition": sku.get("edition"),
            "version": ver.major,
            "project": project, "region": region,
        }
        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        gcp_labels = build_gcp_labels(cfg, engine=profile.name, ttl_days=ttl_days)
        remove_after = remove_after_date(ttl_days)

        with history.begin_update(history.Op.PROVISION_DATABASE, origin, params=params):
            admin_pw = lsec.materialize_dba_password(scope, instance_name, admin)
            state.put_spec(epoch, service=profile.service_short,
                           dba_user=admin, server_name=instance_name,
                           db_name=n.db, port=str(port))

            with gcp_client() as gcp:
                existing = gcp_instance_get(gcp, project, instance_name)
                if existing is None:
                    body = {
                        "name": instance_name,
                        "databaseVersion": ver.gcp_value,
                        "region": region,
                        "settings": {
                            "tier": sku["tier"],
                            "edition": sku["edition"],
                            "userLabels": gcp_labels,
                            "dataDiskSizeGb": str(max(spec.storage_gb, gcp_min["storage_gb"])),
                            "dataDiskType": recipe["data_disk_type"],
                            "backupConfiguration": gcp_backup_cfg(
                                env,
                                binary_log=recipe.get("binary_log", False),
                                pitr=recipe.get("pitr", False),
                            ),
                            "ipConfiguration": {
                                "ipv4Enabled": True,
                                "sslMode": gcp_ssl_mode(env),
                                "authorizedNetworks": [],
                            },
                            "deletionProtectionEnabled": gcp_deletion_protection(env),
                        },
                    }
                    if recipe.get("database_flags"):
                        body["settings"]["databaseFlags"] = recipe["database_flags"]
                    if recipe.get("needs_root_password"):
                        body["rootPassword"] = admin_pw
                    if create_json:
                        import json as _json
                        _deep_merge(body, _json.loads(create_json))
                        print(f"==> Applying create_json override: {list(_json.loads(create_json).keys())}")
                    from forgedb.cloudkit.http import log_create
                    url = gcp_instances_url(project)
                    log_create("POST", url, body)
                    op = raise_for_body(gcp.post(url, json=body)).json()
                    print(
                        f"==> Creating Cloud SQL {profile.display_name} '{instance_name}' "
                        "- waiting for RUNNABLE ..."
                    )
                    poll_gcp_op(gcp, project, op["name"],
                                label=f"create '{instance_name}'", timeout=1800)
                    lsec.set_dba_password(scope, instance_name, admin, admin_pw)
                else:
                    print(f"==> Cloud SQL '{instance_name}' already exists - skipping")

                # Ready/RUNNABLE wait is tuned per engine in engines.yaml
                # (aliases.managed.gcp_cloud_sql.ready_timeout); returns as soon
                # as the instance is RUNNABLE, so the ceiling is harmless.
                gcp_instance_ready(
                    gcp, project, instance_name,
                    timeout=versions.get_cloud_ready_timeout(
                        profile.versions_key, "gcp_cloud_sql", default=1800),
                )
                _upsert_host = "" if profile.name == "sqlserver" else "%"
                gcp_upsert_user(gcp, project, instance_name, admin, admin_pw,
                                host=_upsert_host)
                lsec.set_dba_password(scope, instance_name, admin, admin_pw)

                host = gcp_public_ip(gcp, project, instance_name)
                refresh_laptop_firewall_gcp(
                    gcp, project, instance_name, shared,
                    extra_cidrs=parse_extra_cidrs(additional_cidrs),
                )
                state.put_spec(epoch, service=profile.service_short, host_fqdn=host)

                if recipe.get("needs_db_create", True):
                    gcp_ensure_database(
                        gcp, project, instance_name, n.db,
                        charset=recipe.get("charset") or "",
                        collation=recipe.get("collation") or "",
                    )

                can_kwargs: dict[str, Any] = {}
                if recipe.get("can_connect_trust"):
                    can_kwargs["trust"] = True
                if admin_pw and not engine_mod.can_connect(
                    host, port, admin, admin_pw, **can_kwargs,
                ):
                    admin_pw = gen_password()
                    print("==> Resetting admin password ...")
                    gcp_upsert_user(gcp, project, instance_name, admin, admin_pw,
                                    host=_upsert_host)
                    lsec.set_dba_password(scope, instance_name, admin, admin_pw)

            conf_args = dict(recipe.get("configure_args", {}))
            conf_args.update(engine_opts)
            conn_blob = profile.configure(
                scope, host, port, admin, admin_pw, n.db,
                instance_name, conf_args.pop("access_type", "public"),
                "gcp", region,
                gcp_instance=instance_name,
                cloud_ctx={"project": project, "region": region},
                service=profile.service_short,
                **({"remove_after": remove_after} if remove_after else {}),
                **conf_args,
            )
            lsec.write(scope, instance_name, conn_blob)

    lsec.print_done(host=host, port=port)
    print(
        f"    size={size}  tier={sku['tier']}  "
        f"storage={max(spec.storage_gb, gcp_min['storage_gb'])}GB  "
        f"version={ver.major}  env={env}"
    )
    lsec.print_push_hint(scope, instance_name)
    return conn_blob


def teardown(profile: EngineProfile, cfg: object, epoch_pin: str = "",
             delete_secret: bool = False) -> None:
    profile.require_recipe("gcp_cloud_sql", "GCP Cloud SQL")
    scope, n, ctx = _load_gcp_ctx(profile, cfg, epoch_pin)
    with gcp_client() as gcp:
        delete_gcp_instance(gcp, ctx.project, n.server)
    lsec.teardown_hints(
        scope, n.server, done_msg="==> Teardown complete.",
        delete_secret=delete_secret,
    )


def stop(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    profile.require_recipe("gcp_cloud_sql", "GCP Cloud SQL")
    _scope, n, ctx = _load_gcp_ctx(profile, cfg, epoch_pin)
    with gcp_client() as gcp:
        stop_gcp_instance(gcp, ctx.project, n.server)


def start(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    profile.require_recipe("gcp_cloud_sql", "GCP Cloud SQL")
    _scope, n, ctx = _load_gcp_ctx(profile, cfg, epoch_pin)
    with gcp_client() as gcp:
        start_gcp_instance(gcp, ctx.project, n.server)


def reset_admin_password(
    cfg: object,
    server_name: str,
    new_pw: str,
    *,
    admin_user: str = "",
    engine: str = "",
) -> None:
    """Force-reset the Cloud SQL admin user password via the Users API.

    Called by the password rotation flow when the stored admin password is
    unknown or stale.  *admin_user* is taken from the stored blob's
    ``dba.user`` field; falls back to ``"root"`` when not provided.
    *engine* is the forgedb engine name (e.g. "sqlserver") used to omit the
    MySQL-only ``host`` parameter for SQL Server.
    """
    project, _ = resolve_gcp_cfg(cfg)
    user = admin_user or "root"
    print(f"==> [rotate/gcp] upsert user '{user}' on '{server_name}' ...")
    with gcp_client() as gcp:
        gcp_upsert_user(gcp, project, server_name, user, new_pw,
                        host="" if engine == "sqlserver" else "%")

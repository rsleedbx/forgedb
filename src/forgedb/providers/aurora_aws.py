"""
Generic AWS Aurora provider driven by EngineProfile.aws_aurora.

Supports MySQL (aurora-mysql) and PostgreSQL (aurora-postgresql). Reads:

    engine_id, family_template, port, params, apply_methods, version_lookup,
    service_short, cpg_suffix, configure_args.

Aurora differs from RDS:
  - Cluster + writer instance (delete writer first on teardown).
  - Cluster parameter group, not instance parameter group.
  - No AllocatedStorage / StorageType (storage auto-scales).
  - Cluster writer endpoint (not instance endpoint).
"""
from __future__ import annotations

from typing import Any

from forgedb.cloudkit import aws_session
from forgedb.cloudkit.http import parse_extra_cidrs
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_aws_tags, remove_after_date
from forgedb.clouds.aws.aurora import (
    delete_aurora_cluster,
    ensure_cluster_parameter_group,
    get_cluster_parameter_group_value,
    latest_aurora_mysql_version,
    latest_aurora_pg_version,
    poll_aurora_cluster_available,
    start_aurora_cluster,
    stop_aurora_cluster,
)
from forgedb.clouds.aws.network import (
    resolve_lfc_security_group,
    resolve_subnet_group,
    resolve_user_security_group,
)
from forgedb.clouds.aws.rds import delete_rds_instance, poll_rds_available
from forgedb.clouds.aws.resolve import require_aws_cfg
from forgedb.core import history, local_secrets as lsec, sizing, versions
from forgedb.core.cloud_ctx import aws_cloud_ctx, aws_ctx
from forgedb.core.env_policy import aws_aurora_cluster_env_kwargs
from forgedb.core.names import CONVENTION
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.engines.base import EngineProfile


_VERSION_LOOKUPS = {
    "latest_aurora_mysql_version": latest_aurora_mysql_version,
    "latest_aurora_pg_version": latest_aurora_pg_version,
}


def _load_aurora_ctx(
    service: str, cfg: object, epoch_pin: str,
) -> tuple[str, Any, Any]:
    """Resolve scope + state + naming context for teardown/stop/start."""
    scope = resolve_local_scope(cfg)
    with open_state(cfg, cloud="aws") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        _server = state.get(f"{service}/server_name")
        ctx = aws_ctx(lsec.read(scope, _server) if _server else None, cfg)
        n = CONVENTION.db_names(pfx, service, ctx.region, epoch)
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
    version: str = "lts",
    env: str = "dev",
    create_json: str = "",
    additional_cidrs: str = "",
    **engine_opts: Any,
) -> dict:
    recipe = profile.require_recipe("aws_aurora", "AWS Aurora")

    spec = sizing.resolve(size, cloud="aws_aurora", db_type=profile.versions_key,
                          cpu=cpu, ram_gb=ram_gb)
    ver = versions.resolve_version(profile.versions_key, version, deployment="aws_aurora")
    sku = sizing.resolve_sku("aws_aurora", profile.versions_key, spec)
    scope = resolve_local_scope(cfg)
    admin = profile.default_admin
    port = recipe["port"]
    service = recipe["service_short"]

    with open_state(cfg, cloud="aws") as state:
        aws = require_aws_cfg(cfg, state)
        session = aws_session(aws.profile or None)
        rds = session.client("rds", region_name=aws.region)
        ec2 = session.client("ec2", region_name=aws.region)

        epoch, pfx = state.init_run(epoch_pin, cfg)
        n = CONVENTION.db_names(pfx, service, aws.region, epoch)
        shared = CONVENTION.shared_names(resolve_shared_prefix(cfg))

        cluster_id = n.server
        instance_id = f"{n.server}-primary"
        cpg_name = f"{shared.aws_param_grp}-{recipe['cpg_suffix']}"

        aurora_version = _VERSION_LOOKUPS[recipe["version_lookup"]](rds, ver.major)
        cpg_family = recipe["family_template"].format(major=ver.major)

        origin = {"scope": scope, "cloud": "aws", "engine": profile.name + "-aurora",
                  "instance": n.server}
        params = {
            "in_size": size, "in_version": version, "in_env": env,
            "in_cpu": cpu, "in_ram_gb": ram_gb,
            "cpu": spec.cpu, "ram_gb": spec.ram_gb,
            "version": aurora_version,
            "instance_class": sku["instance_class"],
            "aws_region": aws.region, "aws_profile": aws.profile,
            "vpc_id": aws.vpc_id,
        }
        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        aws_tags = build_aws_tags(cfg, name=n.server, ttl_days=ttl_days)
        remove_after = remove_after_date(ttl_days)

        with history.begin_update(history.Op.PROVISION_DATABASE, origin, params=params):
            admin_pw = lsec.materialize_dba_password(scope, n.server, admin)
            state.put_spec(epoch, service=service,
                           dba_user=admin, server_name=n.server,
                           db_name=n.db, port=str(port))

            cpg_params = dict(recipe["params"])
            for lib in recipe.get("params_preload_append", []):
                current = get_cluster_parameter_group_value(rds, cpg_name, "shared_preload_libraries")
                libs = [s.strip() for s in current.split(",") if s.strip()]
                if lib not in libs:
                    libs.append(lib)
                cpg_params["shared_preload_libraries"] = ",".join(libs)
            ensure_cluster_parameter_group(
                rds, cpg_name, cpg_family,
                cpg_params, recipe.get("apply_methods", {}),
            )
            sng_name = resolve_subnet_group(rds, aws.vpc_id, shared, list(getattr(cfg.aws, "subnet_ids", []) or []))
            lfc_sg_id = resolve_lfc_security_group(ec2, aws.vpc_id, port, parse_extra_cidrs(additional_cidrs, max_rules=60), shared)
            user_sg_id = resolve_user_security_group(
                ec2, aws.vpc_id, port, shared, parse_extra_cidrs(additional_cidrs, max_rules=60),
            )

            cluster_exists = False
            try:
                rds.describe_db_clusters(DBClusterIdentifier=cluster_id)
                print(f"==> Aurora cluster '{cluster_id}' already exists - skipping")
                cluster_exists = True
            except rds.exceptions.DBClusterNotFoundFault:
                create_kwargs: dict[str, Any] = dict(
                    DBClusterIdentifier=cluster_id,
                    Engine=recipe["engine_id"],
                    EngineVersion=aurora_version,
                    MasterUsername=admin,
                    MasterUserPassword=admin_pw,
                    DBSubnetGroupName=sng_name,
                    VpcSecurityGroupIds=[lfc_sg_id, user_sg_id],
                    DBClusterParameterGroupName=cpg_name,
                    Port=port,
                    StorageEncrypted=True,
                    **aws_aurora_cluster_env_kwargs(env),
                )
                if recipe.get("needs_db_name"):
                    create_kwargs["DatabaseName"] = n.db
                if aws_tags:
                    create_kwargs["Tags"] = aws_tags
                if create_json:
                    import json as _json
                    _deep_merge(create_kwargs, _json.loads(create_json))
                    print(f"==> Applying create_json override: {list(_json.loads(create_json).keys())}")
                from forgedb.cloudkit import log_create
                log_create("rds.create_db_cluster", cluster_id, create_kwargs)
                rds.create_db_cluster(**create_kwargs)
                print(f"==> Created Aurora cluster '{cluster_id}' - waiting for available ...")
                lsec.set_dba_password(scope, n.server, admin, admin_pw)

            try:
                rds.describe_db_instances(DBInstanceIdentifier=instance_id)
                print(f"==> Aurora instance '{instance_id}' already exists - skipping")
            except rds.exceptions.DBInstanceNotFoundFault:
                from forgedb.cloudkit import log_create
                _aurora_inst = {
                    "DBInstanceIdentifier": instance_id,
                    "DBClusterIdentifier": cluster_id,
                    "DBInstanceClass": sku["instance_class"],
                    "Engine": recipe["engine_id"],
                    "PubliclyAccessible": True,
                }
                log_create("rds.create_db_instance (Aurora writer)", instance_id, _aurora_inst)
                rds.create_db_instance(**_aurora_inst)
                print(f"==> Created Aurora writer instance '{instance_id}'")

            poll_rds_available(rds, instance_id, timeout=1800)

            cluster = poll_aurora_cluster_available(rds, cluster_id, timeout=300)
            if cluster.get("DBClusterMembers") and not cluster_exists:
                print("==> Rebooting writer to apply cluster parameters ...")
                rds.reboot_db_instance(DBInstanceIdentifier=instance_id)
                poll_rds_available(rds, instance_id,
                                   label=f"reboot '{instance_id}'", timeout=600)
                cluster = rds.describe_db_clusters(
                    DBClusterIdentifier=cluster_id,
                )["DBClusters"][0]

            host, _port = cluster["Endpoint"], cluster["Port"]
            lsec.set_dba_password(scope, n.server, admin, admin_pw)
            state.put_spec(epoch, service=service, dba_user=admin, host_fqdn=host)

            from forgedb.engines.base import get_engine_configure
            engine_mod = get_engine_configure(profile.name)
            try:
                if not engine_mod.can_connect(host, _port, admin, admin_pw):
                    admin_pw = gen_password()
                    print("==> Resetting admin password ...")
                    rds.modify_db_cluster(
                        DBClusterIdentifier=cluster_id,
                        MasterUserPassword=admin_pw,
                        ApplyImmediately=True,
                    )
                    poll_aurora_cluster_available(rds, cluster_id,
                                                  label=f"password reset '{cluster_id}'")
                    lsec.set_dba_password(scope, n.server, admin, admin_pw)
            except RuntimeError:
                raise SystemExit(
                    f"\n[ERROR] TCP {host}:{_port} unreachable.\n"
                    f"  Your /24 is in shared user SG {user_sg_id}.\n"
                    f"  Check: VPC routing, PubliclyAccessible=True on writer, and SG rules."
                ) from None

            conf_args = dict(recipe.get("configure_args", {}))
            conf_args.update(engine_opts)
            conn_blob = profile.configure(
                scope, host, _port, admin, admin_pw, n.db,
                n.server, conf_args.pop("access_type", "public"),
                "aws", aws.region,
                cloud_ctx=aws_cloud_ctx(aws),
                **({"remove_after": remove_after} if remove_after else {}),
                **conf_args,
            )
            lsec.write(scope, n.server, conn_blob)

    lsec.print_done(host=host, port=_port)
    print(
        f"    size={size}  instance={sku['instance_class']}  "
        f"version={aurora_version}  env={env}"
    )
    lsec.print_push_hint(scope, n.server)
    return conn_blob


def teardown(profile: EngineProfile, cfg: object, epoch_pin: str = "",
             delete_secret: bool = False) -> None:
    recipe = profile.require_recipe("aws_aurora", "AWS Aurora")
    scope, n, ctx = _load_aurora_ctx(recipe["service_short"], cfg, epoch_pin)
    session = aws_session(ctx.profile or None)
    rds = session.client("rds", region_name=ctx.region)
    delete_rds_instance(rds, f"{n.server}-primary")
    delete_aurora_cluster(rds, n.server)
    # Cluster parameter groups are shared across all Aurora instances under the
    # same shared_group_prefix and must NOT be deleted on individual teardown.
    lsec.teardown_hints(
        scope, n.server, done_msg="==> Teardown complete.",
        delete_secret=delete_secret,
    )


def stop(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    recipe = profile.require_recipe("aws_aurora", "AWS Aurora")
    _scope, n, ctx = _load_aurora_ctx(recipe["service_short"], cfg, epoch_pin)
    rds = aws_session(ctx.profile or None).client("rds", region_name=ctx.region)
    stop_aurora_cluster(rds, n.server)


def start(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    recipe = profile.require_recipe("aws_aurora", "AWS Aurora")
    _scope, n, ctx = _load_aurora_ctx(recipe["service_short"], cfg, epoch_pin)
    rds = aws_session(ctx.profile or None).client("rds", region_name=ctx.region)
    start_aurora_cluster(rds, n.server)

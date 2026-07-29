"""
Generic AWS RDS provider driven by EngineProfile.aws_rds.

Supports MySQL, PostgreSQL, SQL Server SE, Oracle SE2 by reading the
engine-specific recipe from PROFILE.aws_rds:

    engine_id, family_template, port, param_group_suffix, params,
    apply_methods, use_option_group, option_group_suffix, license_model,
    use_version_lookup, version_lookup, needs_db_name, db_name_arg,
    char_set, ensure_backup_retention, reboot_on_pending, configure_args.

Shared infrastructure (LFC SG, user SG, subnet group) is reused across
instances and never deleted on teardown.
"""
from __future__ import annotations

from typing import Any

from forgedb.cloudkit import aws_session
from forgedb.cloudkit.http import parse_extra_cidrs
from forgedb.cloudkit.tags import DEFAULT_TTL_DAYS, build_aws_tags, remove_after_date
from forgedb.clouds.aws.aurora import (
    delete_aurora_cluster,
    ensure_cluster_parameter_group,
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
from forgedb.clouds.aws.rds import (
    delete_rds_instance,
    ensure_parameter_group,
    get_parameter_group_value,
    latest_engine_version,
    poll_rds_available,
    start_rds_instance,
    stop_rds_instance,
)
from forgedb.clouds.aws.resolve import require_aws_cfg
from forgedb.core import history, local_secrets as lsec, sizing, versions
from forgedb.core.cloud_ctx import aws_cloud_ctx, aws_ctx
from forgedb.core.env_policy import aws_env_kwargs
from forgedb.core.names import CONVENTION
from forgedb.core.state import gen_password, open_state, resolve_local_scope, resolve_shared_prefix
from forgedb.engines.base import EngineProfile


# ── Provisioning helpers ──────────────────────────────────────────────────────

def _resolve_engine_version(rds: Any, recipe: dict, ver: Any) -> str:
    """Return the full engine version string, querying AWS for it when needed."""
    if recipe.get("use_version_lookup"):
        return latest_engine_version(rds, recipe["engine_id"], ver.rds_value)
    return ver.rds_value


def _ensure_rds_groups(
    rds: Any, shared_arm: str, recipe: dict, ver: Any, major_version: str,
) -> dict[str, Any]:
    """Ensure parameter / option groups exist; return their create-kwargs additions.

    Groups are named {shared_arm}-{suffix} so they are shared across all
    instances of the same engine type under the same shared_group_prefix.
    They are never deleted on individual DB teardown.
    """
    extra: dict[str, Any] = {}
    if recipe.get("params"):
        pg_name = f"{shared_arm}-{recipe['param_group_suffix']}"
        params = dict(recipe["params"])
        for lib in recipe.get("params_preload_append", []):
            current = get_parameter_group_value(rds, pg_name, "shared_preload_libraries")
            libs = [s.strip() for s in current.split(",") if s.strip()]
            if lib not in libs:
                libs.append(lib)
            params["shared_preload_libraries"] = ",".join(libs)
        ensure_parameter_group(
            rds, pg_name, recipe["family_template"].format(major=ver.major),
            params, recipe.get("apply_methods", {}),
        )
        extra["DBParameterGroupName"] = pg_name
    if recipe.get("use_option_group"):
        og_name = f"{shared_arm}-{recipe['option_group_suffix']}"
        _ensure_option_group(rds, og_name, recipe["engine_id"], major_version)
        if recipe.get("option_group_options"):
            _ensure_option_group_options(rds, og_name, recipe["option_group_options"])
        extra["OptionGroupName"] = og_name
    return extra


def _deep_merge(base: dict, override: dict) -> None:
    """Recursively merge *override* into *base* in-place (override wins on conflicts)."""
    for k, v in override.items():
        if k in base and isinstance(base[k], dict) and isinstance(v, dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v


def _create_rds_if_needed(
    rds: Any, n: Any, recipe: dict, sku: dict,
    admin: str, admin_pw: str, spec: Any,
    sng_name: str, lfc_sg_id: str, user_sg_id: str,
    engine_version: str, env: str,
    extra_kwargs: dict[str, Any],
    scope: str,
    create_json: str = "",
    aws_tags: list[dict[str, str]] | None = None,
    aws_min: dict[str, int] | None = None,
) -> None:
    """Create the RDS instance if it does not already exist."""
    try:
        rds.describe_db_instances(DBInstanceIdentifier=n.server)
        print(f"==> RDS instance '{n.server}' already exists - skipping")
        return
    except rds.exceptions.DBInstanceNotFoundFault:
        pass
    create_kwargs: dict[str, Any] = dict(extra_kwargs)
    create_kwargs.update(
        DBInstanceIdentifier=n.server,
        DBInstanceClass=sku["instance_class"],
        Engine=recipe["engine_id"],
        EngineVersion=engine_version,
        MasterUsername=admin,
        MasterUserPassword=admin_pw,
        DBSubnetGroupName=sng_name,
        VpcSecurityGroupIds=[lfc_sg_id, user_sg_id],
        AllocatedStorage=max(spec.storage_gb, (aws_min or {}).get("storage_gb", 20)),
        StorageType="gp3",
        StorageEncrypted=True,
        PubliclyAccessible=True,
        **aws_env_kwargs(env),
    )
    if recipe.get("needs_db_name"):
        create_kwargs["DBName"] = recipe.get("db_name_arg") or n.db
    if recipe.get("license_model"):
        create_kwargs["LicenseModel"] = recipe["license_model"]
    if recipe.get("char_set"):
        create_kwargs["CharacterSetName"] = recipe["char_set"]
    if aws_tags:
        create_kwargs["Tags"] = aws_tags
    if create_json:
        import json as _json
        _deep_merge(create_kwargs, _json.loads(create_json))
        print(f"==> Applying create_json override: {list(_json.loads(create_json).keys())}")
    from forgedb.cloudkit.http import log_create
    log_create("rds.create_db_instance", n.server, create_kwargs)
    rds.create_db_instance(**create_kwargs)
    print(f"==> Created RDS instance '{n.server}' - waiting for available ...")
    lsec.set_dba_password(scope, n.server, admin, admin_pw)


def _apply_binlog_and_reboots(rds: Any, n: Any, recipe: dict, inst: dict) -> dict:
    """Enable backup retention (for binlog) and apply any pending parameter reboots."""
    if recipe.get("ensure_backup_retention") and inst.get("BackupRetentionPeriod", 0) < 1:
        print("==> Enabling backup retention (required for binary log / CDC) ...")
        rds.modify_db_instance(
            DBInstanceIdentifier=n.server,
            BackupRetentionPeriod=1,
            ApplyImmediately=True,
        )
        poll_rds_available(rds, n.server,
                           label=f"backup retention '{n.server}'", timeout=600)
        print("==> Rebooting to activate binary logging ...")
        rds.reboot_db_instance(DBInstanceIdentifier=n.server)
        inst = poll_rds_available(
            rds, n.server, label=f"reboot for binary log '{n.server}'", timeout=600,
        )
    if recipe.get("reboot_on_pending") and inst.get("PendingModifiedValues"):
        print("==> Rebooting to apply parameter group changes ...")
        rds.reboot_db_instance(DBInstanceIdentifier=n.server)
        inst = poll_rds_available(
            rds, n.server, label=f"reboot '{n.server}'", timeout=600,
        )
    return inst


def _verify_reset_admin_pw(
    rds: Any, n: Any, engine_mod: Any,
    host: str, port: int,
    admin: str, admin_pw: str,
    scope: str, user_sg_id: str,
    catalog: str = "",
) -> str:
    """Verify the admin password, resetting it via RDS if the login fails."""
    try:
        if admin_pw and not engine_mod.can_connect(host, port, admin, admin_pw, catalog=catalog):
            admin_pw = gen_password()
            print("==> Resetting admin password ...")
            rds.modify_db_instance(
                DBInstanceIdentifier=n.server,
                MasterUserPassword=admin_pw,
                ApplyImmediately=True,
            )
            poll_rds_available(rds, n.server, label=f"password reset '{n.server}'")
            lsec.set_dba_password(scope, n.server, admin, admin_pw)
    except RuntimeError:
        raise SystemExit(
            f"\n[ERROR] TCP {host}:{port} unreachable.\n"
            f"  Your /24 is in shared user SG {user_sg_id}.\n"
            f"  Check: VPC routing, PubliclyAccessible=True, and SG rules."
        ) from None
    return admin_pw


# ── Option group helpers (SQL Server) ────────────────────────────────────────

def _ensure_option_group(rds, group_name: str, engine_name: str, major_version: str) -> str:
    try:
        rds.describe_option_groups(OptionGroupName=group_name)
        print(f"==> Option group '{group_name}' already exists - skipping")
    except rds.exceptions.OptionGroupNotFoundFault:
        from forgedb.cloudkit import log_create
        log_create("rds.create_option_group", group_name, {
            "OptionGroupName": group_name, "EngineName": engine_name,
            "MajorEngineVersion": major_version,
        })
        rds.create_option_group(
            OptionGroupName=group_name,
            EngineName=engine_name,
            MajorEngineVersion=major_version,
            OptionGroupDescription=group_name,
        )
        print(f"==> Created option group '{group_name}'")
    return group_name


def _ensure_option_group_options(
    rds, group_name: str,
    options: list[dict],
) -> None:
    """Idempotently add *options* to an existing option group.

    Each entry in *options* is a dict with keys matching the boto3
    ``modify_option_group`` OptionsToInclude structure:
        {"OptionName": "MARIADB_AUDIT_PLUGIN",
         "OptionSettings": [{"Name": "SERVER_AUDIT_EVENTS", "Value": "CONNECT,QUERY"}]}

    Options already present are skipped.
    """
    resp = rds.describe_option_groups(OptionGroupName=group_name)
    existing = {
        o["OptionName"]
        for og in resp["OptionGroupsList"]
        for o in og.get("Options", [])
    }
    to_add = [o for o in options if o["OptionName"] not in existing]
    if not to_add:
        print(f"==> Option group '{group_name}' options already present - skipping")
        return
    from forgedb.cloudkit import log_create
    log_create("rds.modify_option_group", group_name, {
        "OptionGroupName": group_name,
        "OptionsToInclude": to_add,
    })
    rds.modify_option_group(
        OptionGroupName=group_name,
        OptionsToInclude=to_add,
        ApplyImmediately=True,
    )
    names = [o["OptionName"] for o in to_add]
    print(f"==> Added options to '{group_name}': {names}")


def _delete_option_group(rds, group_name: str) -> None:
    from botocore.exceptions import ClientError
    from forgedb.cloudkit import log_create
    try:
        log_create("rds.delete_option_group", group_name, {"OptionGroupName": group_name})
        rds.delete_option_group(OptionGroupName=group_name)
        print(f"==> Deleted option group '{group_name}'")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if "NotFound" in code or "OptionGroupNotFound" in code:
            print(f"==> Option group '{group_name}' already gone - skipping")
        else:
            raise


# ── Lifecycle ────────────────────────────────────────────────────────────────

def _load_aws_ctx(
    profile: EngineProfile, cfg: object, epoch_pin: str,
) -> tuple[str, Any, Any]:
    """Resolve scope + state + naming context for teardown/stop/start."""
    scope = resolve_local_scope(cfg)
    with open_state(cfg, cloud="aws") as state:
        epoch, pfx = state.init_run(epoch_pin, cfg)
        _server = state.get(f"{profile.service_short}/server_name")
        ctx = aws_ctx(lsec.read(scope, _server) if _server else None, cfg)
        n = CONVENTION.db_names(pfx, profile.service_short, ctx.region, epoch)
    return scope, n, ctx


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
    """Provision an AWS RDS instance + configure for LFC. Returns conn_blob."""
    recipe = profile.require_recipe("aws_rds", "AWS RDS")
    aws_min = sizing.aws_rds_min(profile.versions_key)

    spec = sizing.resolve(size, cloud="aws", db_type=profile.versions_key,
                          cpu=cpu, ram_gb=ram_gb, storage_gb=storage_gb)
    ver = versions.resolve_version(profile.versions_key, version, deployment="aws_rds")
    sku = sizing.resolve_sku("aws", profile.versions_key, spec)
    scope = resolve_local_scope(cfg)
    admin = profile.default_admin
    port = recipe["port"]

    with open_state(cfg, cloud="aws") as state:
        aws = require_aws_cfg(cfg, state)
        session = aws_session(aws.profile or None)
        rds = session.client("rds", region_name=aws.region)
        ec2 = session.client("ec2", region_name=aws.region)

        epoch, pfx = state.init_run(epoch_pin, cfg)
        n = CONVENTION.db_names(pfx, profile.service_short, aws.region, epoch)
        shared = CONVENTION.shared_names(resolve_shared_prefix(cfg))

        engine_version = _resolve_engine_version(rds, recipe, ver)
        major_version = ".".join(engine_version.split(".")[:2])

        origin = {
            "scope": scope, "cloud": "aws", "engine": profile.name,
            "instance": n.server,
        }
        params = {
            "in_size": size, "in_version": version, "in_env": env,
            "in_cpu": cpu, "in_ram_gb": ram_gb, "in_storage_gb": storage_gb,
            "cpu": spec.cpu, "ram_gb": spec.ram_gb,
            "storage_gb": max(spec.storage_gb, aws_min["storage_gb"]),
            "version": engine_version,
            "instance_class": sku["instance_class"],
            "aws_region": aws.region, "aws_profile": aws.profile,
            "vpc_id": aws.vpc_id,
        }
        ttl_days = cfg.app.ttl_days if hasattr(cfg, "app") else DEFAULT_TTL_DAYS
        aws_tags = build_aws_tags(cfg, name=n.server, ttl_days=ttl_days)
        remove_after = remove_after_date(ttl_days)

        with history.begin_update(history.Op.PROVISION_DATABASE, origin, params=params):
            admin_pw = lsec.materialize_dba_password(scope, n.server, admin)
            state.put_spec(epoch, service=profile.service_short,
                           dba_user=admin, server_name=n.server,
                           db_name=n.db, port=str(port))

            extra_create_kwargs = _ensure_rds_groups(rds, shared.aws_param_grp, recipe, ver, major_version)
            sng_name  = resolve_subnet_group(rds, aws.vpc_id, shared, list(getattr(cfg.aws, "subnet_ids", []) or []))
            lfc_sg_id = resolve_lfc_security_group(ec2, aws.vpc_id, port, parse_extra_cidrs(additional_cidrs, max_rules=60), shared)
            user_sg_id = resolve_user_security_group(
                ec2, aws.vpc_id, port, shared, parse_extra_cidrs(additional_cidrs, max_rules=60),
            )

            _create_rds_if_needed(
                rds, n, recipe, sku, admin, admin_pw, spec,
                sng_name, lfc_sg_id, user_sg_id, engine_version, env,
                extra_create_kwargs, scope,
                create_json=create_json,
                aws_tags=aws_tags,
                aws_min=aws_min,
            )

            inst = poll_rds_available(rds, n.server,
                                      timeout=recipe.get("create_timeout", 1800))
            inst = _apply_binlog_and_reboots(rds, n, recipe, inst)

            host, _port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
            lsec.set_dba_password(scope, n.server, admin, admin_pw)
            state.put_spec(epoch, service=profile.service_short, dba_user=admin, host_fqdn=host)

            from forgedb.engines.base import get_engine_configure
            engine_mod = get_engine_configure(profile.name)
            conf_args = dict(recipe.get("configure_args", {}))
            conf_args.update(engine_opts)
            db_pos = recipe.get("db_name_arg") if profile.name == "oracle" else n.db
            admin_pw = _verify_reset_admin_pw(
                rds, n, engine_mod, host, _port, admin, admin_pw, scope, user_sg_id,
                catalog=db_pos or "",
            )
            conn_blob = profile.configure(
                scope, host, _port, admin, admin_pw, db_pos,
                n.server, conf_args.pop("access_type", "public"),
                "aws", aws.region,
                cloud_ctx=aws_cloud_ctx(aws),
                service=profile.service_short,
                **({"remove_after": remove_after} if remove_after else {}),
                **conf_args,
            )
            lsec.write(scope, n.server, conn_blob)

    lsec.print_done(host=host, port=_port)
    print(
        f"    size={size}  instance={sku['instance_class']}  "
        f"storage={max(spec.storage_gb, aws_min['storage_gb'])}GB  version={ver.major}  env={env}"
    )
    lsec.print_push_hint(scope, n.server)
    return conn_blob


def teardown(profile: EngineProfile, cfg: object, epoch_pin: str = "",
             delete_secret: bool = False) -> None:
    recipe = profile.require_recipe("aws_rds", "AWS RDS")
    scope, n, ctx = _load_aws_ctx(profile, cfg, epoch_pin)

    session = aws_session(ctx.profile or None)
    rds = session.client("rds", region_name=ctx.region)

    delete_rds_instance(rds, n.server)
    # Parameter and option groups are shared across all instances under the same
    # shared_group_prefix and must NOT be deleted on individual DB teardown.
    # Remove them manually only when decommissioning forgedb entirely.

    lsec.teardown_hints(
        scope, n.server, done_msg="==> Teardown complete.",
        delete_secret=delete_secret,
    )


def stop(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    profile.require_recipe("aws_rds", "AWS RDS")
    _scope, n, ctx = _load_aws_ctx(profile, cfg, epoch_pin)
    rds = aws_session(ctx.profile or None).client("rds", region_name=ctx.region)
    stop_rds_instance(rds, n.server)


def start(profile: EngineProfile, cfg: object, epoch_pin: str = "") -> None:
    profile.require_recipe("aws_rds", "AWS RDS")
    _scope, n, ctx = _load_aws_ctx(profile, cfg, epoch_pin)
    rds = aws_session(ctx.profile or None).client("rds", region_name=ctx.region)
    start_rds_instance(rds, n.server)


def reset_admin_password(cfg: object, server_name: str, new_pw: str) -> None:
    """Force-reset the RDS master user password via ``modify_db_instance``.

    Called by the password rotation flow when the stored admin password is
    unknown or stale.  Blocks until the instance is available again.
    """
    from forgedb.clouds.aws.resolve import require_aws_cfg
    require_aws_cfg(cfg)
    rds = aws_session(getattr(getattr(cfg, "aws", None), "profile", None) or None).client(
        "rds", region_name=getattr(getattr(cfg, "aws", None), "region", "")
    )
    print(f"==> [rotate/aws] modify_db_instance MasterUserPassword for '{server_name}' ...")
    rds.modify_db_instance(
        DBInstanceIdentifier=server_name,
        MasterUserPassword=new_pw,
        ApplyImmediately=True,
    )
    poll_rds_available(rds, server_name, label=f"password reset '{server_name}'")



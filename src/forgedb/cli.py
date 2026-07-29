#!/usr/bin/env python3
"""
Unified forgedb CLI.

Structure (auto-generated from forgedb.matrix.MATRIX):

    forgedb <engine> <cloud> setup     [options]
    forgedb <engine> <cloud> teardown  [options]
    forgedb <engine> <cloud> stop                       (when supported)
    forgedb <engine> <cloud> start                      (when supported)
    forgedb <engine> podman logs                        (podman only)
    forgedb whoami                                      (cross-cloud auth check)
    forgedb history                                     (recent execution events)

Every (engine, cloud) combination listed in matrix.MATRIX gets a sub-app so
adding a new combination requires only an entry in the matrix.
"""

from __future__ import annotations

import importlib
import platform
from typing import TYPE_CHECKING, Any

import typer
from typer.core import TyperGroup

from forgedb.cloudkit import load_settings
from forgedb.container.runtime import default_target
from forgedb.core import sizing
from forgedb.core.versions import (
    DEFAULT_SOURCE,
    SOURCES,
    VERSIONS,
    get_local_min_ram_gb,
)
from forgedb.engines import get_profile
from forgedb.matrix import MATRIX, MatrixEntry, all_engines, clouds_for_engine

if TYPE_CHECKING:
    from pathlib import Path


class _OrderedGroup(TyperGroup):
    """Sort commands alphabetically across both simple commands and sub-groups.

    Typer builds the underlying click group by adding @app.command() entries
    first and add_typer() sub-apps second, regardless of source order.
    Overriding list_commands with sorted() gives a uniform alpha ordering within
    each rich_help_panel section (Databases / Instance / Lakeflow / Inspect / Config / System).
    """

    def list_commands(self, ctx) -> list[str]:  # ctx type matches typer._click.core.Context
        return sorted(self.commands)


app = typer.Typer(
    cls=_OrderedGroup,
    add_completion=True,
    no_args_is_help=True,
    rich_markup_mode="rich",
    help="Multi-cloud LakeFlow Connect database provisioner.",
)


# ── helpers ──────────────────────────────────────────────────────────────────


def _normalize_cloud(name: str) -> str:
    return name.replace("_", "-")


def _emit_fd3(data: dict) -> None:
    """Write *data* as a JSON line to FD 3 if the caller has it open.

    Callers capture it with:  cmd 3>/tmp/result.json  or  cmd 3>&1 1>/dev/tty
    FD 3 is silently ignored when not open (non-scripted / interactive use).
    """
    import json
    import os

    try:
        with os.fdopen(os.dup(3), "w") as fd:
            fd.write(json.dumps(data) + "\n")
    except OSError:
        pass


def _provider(entry: MatrixEntry) -> Any:
    return importlib.import_module(entry.provider_module)


def _common_setup_kwargs(
    size: str,
    cpu: int,
    ram: int,
    storage: int,
    version: str,
    env: str,
    sku_json: str,
    mode: str,
    mi_subnet_cidr: str,
    target: str,
    source: str,
    entry: MatrixEntry,
    create_json: str = "",
    vm: str = "",
    user: str = "",
    key: str = "",
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "size": size,
        "cpu": cpu,
        "ram_gb": ram,
        "version": version,
    }
    if entry.supports_env:
        kwargs["env"] = env
    if entry.supports_storage:
        kwargs["storage_gb"] = storage
    if entry.supports_sku_json and sku_json:
        kwargs["sku_json"] = sku_json
    if entry.supports_mode:
        kwargs["mode"] = mode
    if entry.supports_mi_subnet_cidr and mi_subnet_cidr:
        kwargs["mi_subnet_cidr"] = mi_subnet_cidr
    if entry.supports_target:
        kwargs["target"] = target
        if source:
            kwargs["source"] = source
    if entry.supports_host:
        if source:
            kwargs["source"] = source
        if vm:
            kwargs["vm"] = vm
        if user:
            kwargs["user"] = user
        if key:
            kwargs["key_path"] = key
    if entry.supports_env and create_json:
        # Cloud-managed providers support create_json; podman/azure_vm do not.
        kwargs["create_json"] = create_json
    return kwargs


# ── per-combination command builder ──────────────────────────────────────────


def _build_combo_app(entry: MatrixEntry) -> typer.Typer:
    combo_app = typer.Typer(
        cls=_OrderedGroup,
        add_completion=False,
        no_args_is_help=True,
        help=f"{entry.engine} on {entry.cloud}",
    )

    _eng_versions = VERSIONS.get(entry.engine, {})
    _eng_src_default = DEFAULT_SOURCE.get(entry.engine, "")
    _eng_src_obj = next(
        (s for s in (SOURCES.get(entry.engine) or []) if s.name == _eng_src_default),
        None,
    )
    _lts_key = _eng_src_obj.lts if _eng_src_obj else next(iter(_eng_versions), "")
    _lts_ver = _eng_versions.get(_lts_key)
    _auto_target = default_target()
    _target_help = (
        f"Local Podman backend: native-podman (Linux native daemon) | "
        f"lima-rosetta2-podman (Lima VZ + Rosetta, macOS default) | "
        f"lima-qemu-podman (Lima QEMU, full x86 emulation). "
        f"Default: {_auto_target}."
    )
    _vm_help = (
        "Remote host: vmp secret name from 'forgedb vm list'. Omit to run locally."
    )
    _instance_id_help = (
        "Database instance_id, podman_container name, or conn blob key. "
        "For VM teardown use 'forgedb vm azure teardown --server'."
    )
    _eng_sources = [s.name for s in (SOURCES.get(entry.engine) or [])]
    _eng_default = DEFAULT_SOURCE.get(entry.engine) or (
        _eng_sources[0] if _eng_sources else ""
    )
    _source_opts = " | ".join(_eng_sources) if _eng_sources else "engine default"
    _source_help = f"Image source: {_source_opts}. Default: {_eng_default}."

    if entry.supports_target:
        _default_spec = sizing.resolve("lowest", cloud="local", db_type=entry.engine)
        _default_ram_gb = max(_default_spec.ram_gb, get_local_min_ram_gb(entry.engine))
        _cpu_help = f"Override vCores (default: {_default_spec.cpu})"
        _ram_help = f"Override RAM GB (default: {_default_ram_gb})"
    else:
        _cpu_help = "Override vCores (0 = use size)"
        _ram_help = "Override RAM GB (0 = use size)"

    @combo_app.command("setup")
    def _setup(
        ck_profile: str = typer.Option(
            "default", "--ck-profile", "-p", help="Cloudkit profile"
        ),
        epoch_pin: str = typer.Option("", "--epoch", show_default=False),
        size: str = typer.Option("lowest", "--size", help="free|lowest|xs|s|m|l"),
        cpu: int = typer.Option(0, "--cpu", help=_cpu_help),
        ram: int = typer.Option(0, "--ram", help=_ram_help),
        storage: int = typer.Option(
            0,
            "--storage",
            help="Override storage GB (0 = use size)",
            hidden=not entry.supports_storage,
        ),
        version: str = typer.Option(
            "",
            "--version",
            help="lts|latest|major (e.g. 8.0). Defaults to lts. Mutually exclusive with --ref.",
        ),
        env: str = typer.Option(
            "dev", "--env", help="dev|staging|prod", hidden=not entry.supports_env
        ),
        sku_json: str = typer.Option(
            "",
            "--sku-json",
            show_default=False,
            help="Raw Azure sku JSON override",
            hidden=not entry.supports_sku_json,
        ),
        mode: str = typer.Option(
            "CT",
            "--mode",
            help="CT|CDC replication mode",
            hidden=not entry.supports_mode,
        ),
        mi_subnet_cidr: str = typer.Option(
            "",
            "--mi-subnet-cidr",
            show_default=False,
            help="/27 or larger subnet CIDR",
            hidden=not entry.supports_mi_subnet_cidr,
        ),
        target: str = typer.Option(
            "",
            "--target",
            "-t",
            show_default=False,
            help=_target_help,
            hidden=not entry.supports_target,
        ),
        source: str = typer.Option(
            "",
            "--source",
            show_default=False,
            help=_source_help,
            hidden=not (entry.supports_target or entry.supports_host),
        ),
        ref: str = typer.Option(
            "",
            "--ref",
            show_default=False,
            help=(
                "Ad-hoc container image reference for Podman setup, e.g. "
                "docker.io/library/postgres:16.4. "
                "Tag is derived from the ref; untagged refs pull :latest. "
                "Mutually exclusive with --version."
            ),
            hidden=entry.cloud != "podman",
        ),
        save_snapshot: bool = typer.Option(
            False,
            "--save-snapshot",
            help="Auto-save a volume snapshot after setup",
            hidden=not entry.supports_target,
        ),
        force_restart: bool = typer.Option(
            False,
            "--force-restart",
            help="Tear down a running container whose readiness was never confirmed, then reprovision.",
            hidden=not entry.supports_target,
        ),
        vm: str = typer.Option(
            "", "--vm", help=_vm_help, hidden=not entry.supports_host
        ),
        server: str = typer.Option(
            "",
            "--server",
            help="(not valid at setup — use --vm to name the remote host)",
            hidden=True,
        ),
        user: str = typer.Option(
            "",
            "--user",
            "-u",
            help="SSH username for the remote host (default: $USER).",
            hidden=not entry.supports_host,
        ),
        key: str = typer.Option(
            "",
            "--key",
            "-i",
            help="SSH private key path for the remote host.",
            hidden=not entry.supports_host,
        ),
        catalog: str = typer.Option(
            "",
            "--catalog",
            show_default=False,
            help=(
                "Database/catalog to create and configure "
                "(default: auto-derived from instance identity). "
                "Podman only — maps to the engine's catalog/schema/db argument."
            ),
            hidden=entry.cloud != "podman",
        ),
        create_json: str = typer.Option(
            "",
            "--create-json",
            show_default=False,
            help=(
                "Advanced: raw JSON deep-merged into the cloud create-instance body "
                "before the API call. Any field accepted by the cloud API is valid. "
                'Example (AWS): \'{"MultiAZ": true, "DeletionProtection": true}\''
            ),
            hidden=not entry.supports_env,
        ),
        ttl: int = typer.Option(
            -1,
            "--ttl",
            help=(
                "Time-to-live in days (default: from cloudkit profile, usually 1 day). "
                "Pass 0 to disable expiry (no RemoveAfter tag). "
                "Pass --ttl 7 to keep the resource for 7 days."
            ),
            hidden=not entry.supports_env,
        ),
    ) -> None:
        f"""Provision {entry.label}."""  # noqa: F811
        if server:
            raise typer.BadParameter(
                "--server names an existing database instance (teardown/stop/start). "
                "At setup, use --vm to name the remote host.",
                param_hint="'--server'",
            )
        if ref and version:
            raise typer.BadParameter(
                "--ref and --version are mutually exclusive: "
                "use --ref for an ad-hoc image or --version for a catalogued one.",
                param_hint="'--ref'/'--version'",
            )
        cfg = load_settings(ck_profile)
        # Override app.ttl_days when --ttl is given explicitly
        if ttl >= 0 and hasattr(cfg, "app"):
            cfg.app.ttl_days = ttl
        profile = get_profile(entry.engine)
        kwargs = _common_setup_kwargs(
            size,
            cpu,
            ram,
            storage,
            version,
            env,
            sku_json,
            mode,
            mi_subnet_cidr,
            target,
            source,
            entry,
            create_json=create_json,
            vm=vm,
            user=user,
            key=key,
        )
        if ref and entry.cloud == "podman":
            kwargs["ref"] = ref
        if save_snapshot:
            kwargs["save_snapshot"] = True
        if force_restart:
            kwargs["force_restart"] = True
        if catalog and entry.cloud == "podman":
            from forgedb.providers.podman import engine_operator as _eop
            _op = _eop(entry.engine)
            if _op:
                kwargs[_op.db_arg_key] = catalog
        blob = _provider(entry).setup(profile, cfg, epoch_pin, **kwargs)
        if isinstance(blob, dict) and blob.get("instance_id"):
            _emit_fd3(
                {
                    "secret": blob["instance_id"],
                    "instance_id": blob["instance_id"],
                    "db_type": blob.get("db_type", entry.engine),
                    "host": blob.get("host_fqdn", ""),
                    "port": blob.get("port", 0),
                }
            )

    @combo_app.command("teardown")
    def _teardown(
        ck_profile: str = typer.Option(
            "default", "--ck-profile", "-p", help="Cloudkit profile"
        ),
        epoch_pin: str = typer.Option("", "--epoch"),
        delete_secret: bool = typer.Option(
            False,
            "--delete-secret",
            help="Remove the local conn blob and stored credentials",
        ),
        version: str = typer.Option(
            "lts",
            "--version",
            "-v",
            help="Version alias (lts/latest/specific). "
            "Must match the version used at setup time.",
        ),
        target: str = typer.Option(
            "",
            "--target",
            "-t",
            show_default=False,
            help=_target_help if entry.supports_target else "",
            hidden=not entry.supports_target,
        ),
        source: str = typer.Option(
            "",
            "--source",
            show_default=False,
            help=_source_help,
            hidden=not (entry.supports_target or entry.supports_host),
        ),
        db: str = typer.Option(
            "",
            "--db",
            help=_instance_id_help,
            hidden=not (entry.supports_target or entry.supports_host),
        ),
        server: str = typer.Option(
            "",
            "--server",
            hidden=True,
            help="(alias for --db)",
        ),
        user: str = typer.Option(
            "",
            "--user",
            "-u",
            help="SSH username for the remote host.",
            hidden=not entry.supports_host,
        ),
        key: str = typer.Option(
            "",
            "--key",
            "-i",
            help="SSH private key path.",
            hidden=not entry.supports_host,
        ),
    ) -> None:
        f"""Tear down {entry.label}."""  # noqa: F811
        server = server or db
        cfg = load_settings(ck_profile)
        profile = get_profile(entry.engine)
        kwargs: dict[str, Any] = {"delete_secret": delete_secret, "version": version}
        if entry.supports_target:
            kwargs["target"] = target
            if source:
                kwargs["source"] = source
            if server:
                kwargs["server"] = server
        elif entry.supports_host and source:
            kwargs["source"] = source
        if entry.supports_host:
            if server:
                kwargs["server"] = server
            if user:
                kwargs["user"] = user
            if key:
                kwargs["key_path"] = key
        secret_key = _provider(entry).teardown(profile, cfg, epoch_pin, **kwargs)
        if secret_key:
            _emit_fd3(
                {"secret": secret_key, "db_type": entry.engine, "action": "teardown"}
            )

    if entry.supports_stop_start:

        @combo_app.command("stop")
        def _stop(
            ck_profile: str = typer.Option(
                "default", "--ck-profile", "-p", help="Cloudkit profile"
            ),
            epoch_pin: str = typer.Option("", "--epoch"),
            version: str = typer.Option(
                "lts",
                "--version",
                "-v",
                help="Version alias (lts/latest/specific). "
                "Must match the version used at setup time.",
            ),
            target: str = typer.Option(
                "",
                "--target",
                "-t",
                show_default=False,
                help=_target_help if entry.supports_target else "",
                hidden=not entry.supports_target,
            ),
            source: str = typer.Option(
                "",
                "--source",
                show_default=False,
                help=_source_help,
                hidden=not (entry.supports_target or entry.supports_host),
            ),
            db: str = typer.Option(
                "",
                "--db",
                help=_instance_id_help,
                hidden=not (entry.supports_target or entry.supports_host),
            ),
            server: str = typer.Option(
                "",
                "--server",
                hidden=True,
                help="(alias for --db)",
            ),
            user: str = typer.Option(
                "",
                "--user",
                "-u",
                help="SSH username for the remote host.",
                hidden=not entry.supports_host,
            ),
            key: str = typer.Option(
                "",
                "--key",
                "-i",
                help="SSH private key path.",
                hidden=not entry.supports_host,
            ),
        ) -> None:
            f"""Pause {entry.label} (resume with `start`)."""  # noqa: F811
            server = server or db
            cfg = load_settings(ck_profile)
            profile = get_profile(entry.engine)
            kw: dict[str, Any] = {"version": version}
            if entry.supports_target:
                kw["target"] = target
                if source:
                    kw["source"] = source
                if server:
                    kw["server"] = server
            elif entry.supports_host and source:
                kw["source"] = source
            if entry.supports_host:
                if server:
                    kw["server"] = server
                if user:
                    kw["user"] = user
                if key:
                    kw["key_path"] = key
            secret_key = _provider(entry).stop(profile, cfg, epoch_pin, **kw)
            if secret_key:
                _emit_fd3(
                    {"secret": secret_key, "db_type": entry.engine, "action": "stop"}
                )

        @combo_app.command("start")
        def _start(
            ck_profile: str = typer.Option(
                "default", "--ck-profile", "-p", help="Cloudkit profile"
            ),
            epoch_pin: str = typer.Option("", "--epoch"),
            version: str = typer.Option(
                "lts",
                "--version",
                "-v",
                help="Version alias (lts/latest/specific). "
                "Must match the version used at setup time.",
            ),
            target: str = typer.Option(
                "",
                "--target",
                "-t",
                show_default=False,
                help=_target_help if entry.supports_target else "",
                hidden=not entry.supports_target,
            ),
            source: str = typer.Option(
                "",
                "--source",
                show_default=False,
                help=_source_help,
                hidden=not (entry.supports_target or entry.supports_host),
            ),
            db: str = typer.Option(
                "",
                "--db",
                help=_instance_id_help,
                hidden=not (entry.supports_target or entry.supports_host),
            ),
            server: str = typer.Option(
                "",
                "--server",
                hidden=True,
                help="(alias for --db)",
            ),
            ram: int = typer.Option(
                0,
                "--ram",
                help="Update container memory cap before starting (GB). "
                "0 = keep the limit that was set at setup time.",
                hidden=not entry.supports_target,
            ),
            user: str = typer.Option(
                "",
                "--user",
                "-u",
                help="SSH username for the remote host.",
                hidden=not entry.supports_host,
            ),
            key: str = typer.Option(
                "",
                "--key",
                "-i",
                help="SSH private key path.",
                hidden=not entry.supports_host,
            ),
            catalog: str = typer.Option(
                "",
                "--catalog",
                show_default=False,
                help=(
                    "Catalog/database whose ONLINE state readiness waits for before "
                    "returning (default: the instance's own catalog). Podman only."
                ),
                hidden=entry.cloud != "podman",
            ),
        ) -> None:
            f"""Resume a stopped {entry.label} instance."""  # noqa: F811
            server = server or db
            cfg = load_settings(ck_profile)
            profile = get_profile(entry.engine)
            kw: dict[str, Any] = {"version": version}
            if entry.supports_target:
                kw["target"] = target
                if source:
                    kw["source"] = source
                if server:
                    kw["server"] = server
                if ram:
                    kw["ram_gb"] = ram
            elif entry.supports_host and source:
                kw["source"] = source
            if entry.supports_host:
                if server:
                    kw["server"] = server
                if user:
                    kw["user"] = user
                if key:
                    kw["key_path"] = key
            if catalog and entry.cloud == "podman":
                kw["catalog"] = catalog
            secret_key = _provider(entry).start(profile, cfg, epoch_pin, **kw)
            if secret_key:
                _emit_fd3(
                    {"secret": secret_key, "db_type": entry.engine, "action": "start"}
                )

    if entry.cloud == "podman":

        @combo_app.command("logs")
        def _logs(
            ck_profile: str = typer.Option(
                "default", "--ck-profile", "-p", help="Cloudkit profile"
            ),
            epoch_pin: str = typer.Option("", "--epoch"),
            version: str = typer.Option(
                "lts",
                "--version",
                "-v",
                help="Version alias (lts/latest/specific). "
                "Must match the version used at setup time.",
            ),
            target: str = typer.Option(
                "",
                "--target",
                "-t",
                show_default=False,
                help=_target_help,
            ),
            source: str = typer.Option(
                "",
                "--source",
                show_default=False,
                help=_source_help,
            ),
            db: str = typer.Option(
                "",
                "--db",
                help=_instance_id_help,
            ),
            server: str = typer.Option(
                "",
                "--server",
                hidden=True,
                help="(alias for --db)",
            ),
            tail: int = typer.Option(
                100,
                "--tail",
                "-n",
                help="Number of log lines to show (or initial tail when following).",
            ),
            follow: bool = typer.Option(
                False,
                "--follow",
                "-f",
                help="Follow log output (like tail -f).",
            ),
        ) -> None:
            f"""Show container logs for a {entry.label} instance."""  # noqa: F811
            server = server or db
            cfg = load_settings(ck_profile)
            profile = get_profile(entry.engine)
            kwargs: dict[str, Any] = {
                "version": version,
                "target": target,
                "tail": tail,
                "follow": follow,
            }
            if source:
                kwargs["source"] = source
            if server:
                kwargs["server"] = server
            _provider(entry).logs(profile, cfg, epoch_pin, **kwargs)

    return combo_app


# ── assemble the engine -> cloud -> action tree ──────────────────────────────

for _engine in all_engines():
    _engine_app = typer.Typer(
        cls=_OrderedGroup,
        add_completion=False,
        no_args_is_help=True,
        help=f"Provision the {_engine} database.",
    )
    for _cloud in clouds_for_engine(_engine):
        _entry = next(e for e in MATRIX if e.engine == _engine and e.cloud == _cloud)
        _engine_app.add_typer(_build_combo_app(_entry), name=_normalize_cloud(_cloud))
    app.add_typer(_engine_app, name=_engine, rich_help_panel="Databases")


# ── tool commands (alphabetical) ─────────────────────────────────────────────

# ── Credentials management ────────────────────────────────────────────────────

_cred_app = typer.Typer(
    cls=_OrderedGroup,
    no_args_is_help=True,
    help="Manage the password storage backend (keyring / plaintext-file / ephemeral).",
)
app.add_typer(_cred_app, name="credentials", rich_help_panel="Config")


@_cred_app.command("backend")
def _cred_backend(
    name: str = typer.Argument(
        help="Backend to activate: keyring | plaintext | ephemeral"
    ),
) -> None:
    """Switch the active credentials backend for this session.

    Default backend is plaintext-file (~/.forgedb2/credentials/).
    To make it permanent: set FORGEDB_USE_KEYRING=1 in your shell profile to use the
    OS keychain, or leave unset to keep the plaintext-file default.
    """
    from forgedb.core.credentials import (
        EphemeralCredentialsService,
        KeyringCredentialsService,
        PlaintextFileCredentialsService,
        _set_credentials_service,
        is_keyring_usable,
    )

    if name == "keyring":
        if not is_keyring_usable():
            typer.echo("[error] keyring is not available on this system.", err=True)
            raise typer.Exit(1)
        _set_credentials_service(KeyringCredentialsService())
    elif name in ("plaintext", "plaintext-file"):
        _set_credentials_service(PlaintextFileCredentialsService())
    elif name == "ephemeral":
        _set_credentials_service(EphemeralCredentialsService())
    else:
        typer.echo(
            f"[error] unknown backend {name!r}. Choose: keyring | plaintext | ephemeral",
            err=True,
        )
        raise typer.Exit(1)

    from forgedb.core.credentials import get_credentials_service

    typer.echo(
        f"==> credentials backend switched to: {get_credentials_service().backend_name}"
    )


@_cred_app.command("export")
def _cred_export(
    scope: str = typer.Option("", "--scope", help="Filter by scope (default: all)."),
) -> None:
    """Print all stored passwords to stdout as JSON (for backup / audit).

    WARNING: This prints secrets in plaintext. Use carefully.
    """
    import json as _json
    from forgedb.core.maintenance import credentials_export

    typer.echo(_json.dumps(credentials_export(scope), indent=2))


@_cred_app.command("migrate")
def _cred_migrate(
    scope: str = typer.Option("", "--scope", help="Filter by scope (default: all)."),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show what would be migrated without writing."
    ),
) -> None:
    """Migrate inline passwords from legacy blob JSON files into the credentials backend.

    Reads every conn_blob that still has passwords inline, moves them into the
    credentials service, and rewrites the blob with passwords stripped.
    Safe to run multiple times (idempotent).
    """
    from forgedb.core.maintenance import credentials_migrate

    result = credentials_migrate(scope, dry_run=dry_run)
    for a in result["actions"]:
        typer.echo(
            f"  {'[dry-run] ' if dry_run else ''}migrate {a['scope']}/{a['name']}: {a['fields']}"
        )
    action = "would migrate" if dry_run else "migrated"
    typer.echo(
        f"\n==> {action} {result['migrated']} blob(s) — backend: {result['backend']}"
    )


@_cred_app.command("import-keyring")
def _cred_import_keyring(
    scope: str = typer.Option("", "--scope", help="Filter by scope (default: all)."),
    overwrite: bool = typer.Option(
        True,
        "--overwrite/--no-overwrite",
        help="Overwrite plaintext values that differ from Keychain (default: on).",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show what would be imported without writing."
    ),
) -> None:
    """Copy passwords from the OS Keychain into the plaintext-file backend.

    Recovers instances whose passwords were regenerated after switching the
    default backend from Keychain to plaintext. Servers with no Keychain entry
    are left untouched. Safe to run multiple times (idempotent).
    """
    from forgedb.core.maintenance import credentials_import_keyring

    result = credentials_import_keyring(scope, overwrite=overwrite, dry_run=dry_run)
    if not result["ok"]:
        typer.echo(f"==> keyring unavailable ({result['reason']}) — nothing to import")
        raise typer.Exit(1)
    for a in result["actions"]:
        if a["action"] != "unchanged":
            prefix = "[dry-run] " if dry_run else ""
            typer.echo(
                f"  {prefix}{a['action']:16} {a['scope']}/{a['name']} [{a['field']}]"
            )
    changed = sum(
        1 for a in result["actions"] if a["action"] in ("import", "overwrite")
    )
    verb = "would import" if dry_run else "imported"
    typer.echo(f"\n==> {verb} {changed} field(s) from Keychain")


@_cred_app.command("status")
def _cred_status() -> None:
    """Show the active password-storage backend and keyring availability."""
    from forgedb.core.credentials import (
        get_credentials_service,
        is_keyring_usable,
    )

    svc = get_credentials_service()
    keyring_ok = is_keyring_usable()
    typer.echo(f"Active backend   : {svc.backend_name}")
    typer.echo(f"Keyring usable   : {'yes' if keyring_ok else 'no'}")

    if svc.backend_name == "keyring":
        try:
            import keyring

            be = keyring.get_keyring()
            typer.echo(f"Keyring backend  : {type(be).__name__} ({be.__module__})")
        except Exception:
            pass
    elif (
        svc.backend_name
        == "ephemeral (session only — passwords not persisted separately)"
    ):
        typer.echo(
            "\n[!] Passwords are NOT persisted between sessions.\n"
            "    Switch to the default plaintext-file backend or set FORGEDB_USE_KEYRING=1\n"
            "    for the OS keychain.",
        )
    elif svc.backend_name == "plaintext-file":
        from forgedb.core.paths import FORGEDB_HOME

        typer.echo(f"Credentials dir  : {FORGEDB_HOME / 'credentials'}")


@_cred_app.command("rotate")
def _cred_rotate(
    server: str = typer.Argument(help="Server name (key in the local secrets store)."),
    scope: str = typer.Option(
        "", "--scope", help="Local secrets scope (default: from cloudkit profile)."
    ),
    dba_only: bool = typer.Option(
        False, "--dba-only", help="Rotate admin password only; skip LFC users."
    ),
    lfc_only: bool = typer.Option(
        False, "--lfc-only", help="Rotate LFC users only; skip admin password."
    ),
    user: list[str] = typer.Option(
        [], "--user", help="Rotate only this user. Repeatable. Default: all users."
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Rotate admin and/or LFC user passwords for SERVER.

    Two paths are attempted automatically:

    \b
      Known password  — stored admin password works; ALTER USER used for all
                        rotations (no cloud API call needed).
      Unknown password — stored password is missing or stale; cloud API is
                        used to force-reset the admin password first, then
                        LFC users are rotated using the new credentials.

    Use --user to rotate a subset of users, e.g.:
      --user lfc_user --user lfc_user_public
      --user sqladmin   (rotate only the DBA account)

    After rotation the local secrets store and credentials backend are updated.
    Re-push to Databricks with: forgedb push SERVER
    """
    from forgedb.cloudkit.settings import load_settings
    from forgedb.core import local_secrets as lsec
    from forgedb.core.rotate import resolve_rotate_fns, rotate_server
    from forgedb.core.state import resolve_local_scope

    cfg = load_settings(ck_profile)
    resolved_scope = scope or resolve_local_scope(cfg)

    blob = lsec.read(resolved_scope, server)
    if not isinstance(blob, dict):
        typer.echo(
            f"[error] no conn blob found for '{server}' in scope '{resolved_scope}'.\n"
            f"        Available: {[n for n, _ in lsec.list_all(resolved_scope)]}",
            err=True,
        )
        raise typer.Exit(1)

    try:
        cloud_reset_fn, engine_rotate_fn, can_connect_fn = resolve_rotate_fns(
            blob, cfg, server, resolved_scope
        )
    except NotImplementedError as exc:
        typer.echo(f"[error] {exc}", err=True)
        raise typer.Exit(1)

    rotate_server(
        resolved_scope,
        server,
        cloud_reset_fn=cloud_reset_fn,
        engine_rotate_fn=engine_rotate_fn,
        can_connect_fn=can_connect_fn,
        dba_only=dba_only,
        lfc_only=lfc_only,
        users=list(user) or None,
    )


@app.command("history", rich_help_panel="System")
def _history(
    limit: int = typer.Option(
        20, "--limit", "-n", help="Show the N most recent events"
    ),
) -> None:
    """Show the most recent forgedb execution events."""
    from forgedb.core.history import recent_events

    for ev in recent_events(limit=limit):
        ts = ev.get("ts", "")
        event_type = ev.get("event_type", "")
        msg = ev.get("message", "")
        elapsed_ms = ev.get("elapsed_ms")
        elapsed = f"  {elapsed_ms} ms" if elapsed_ms is not None else ""
        print(f"{ts}  {event_type:18}  {msg}{elapsed}")


# ── MCP server management ────────────────────────────────────────────────────

_mcp_app = typer.Typer(
    cls=_OrderedGroup,
    no_args_is_help=True,
    help="Manage the forgedb MCP server (SSE LaunchAgent).",
)
app.add_typer(_mcp_app, name="mcp", rich_help_panel="System")

_MCP_LABEL = "com.forgedb.mcp-server"
_MCP_PLIST = typer.get_app_dir("") and None  # resolved lazily below
_MCP_LOG = None  # resolved lazily below
_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 8765
_SERVER_NAME = "forgedb"


def _mcp_plist_path() -> "Path":
    from pathlib import Path

    return Path.home() / "Library" / "LaunchAgents" / f"{_MCP_LABEL}.plist"


def _mcp_log_path() -> "Path":
    from pathlib import Path

    return Path.home() / "Library" / "Logs" / "forgedb-mcp-server.log"


def _mcp_plist_xml(host: str, port: int) -> str:
    import sys
    from pathlib import Path

    venv_bin = Path(sys.executable).parent
    sse_bin = venv_bin / "forgedb-server-sse"
    repo = Path(__file__).resolve().parents[3]
    log = _mcp_log_path()
    return f"""\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{_MCP_LABEL}</string>

    <key>ProgramArguments</key>
    <array>
        <string>{sse_bin}</string>
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <true/>

    <key>ThrottleInterval</key>
    <integer>2</integer>

    <key>StandardOutPath</key>
    <string>{log}</string>

    <key>StandardErrorPath</key>
    <string>{log}</string>

    <key>WorkingDirectory</key>
    <string>{repo}</string>
</dict>
</plist>
"""


def _launchctl(*args: str) -> bool:
    import subprocess

    r = subprocess.run(["launchctl", *args], capture_output=True, text=True)
    if r.returncode != 0:
        typer.echo(
            f"  [warn] launchctl {' '.join(args)}: {(r.stderr or r.stdout).strip()}"
        )
    return r.returncode == 0


def _service_loaded() -> bool:
    import subprocess

    r = subprocess.run(
        ["launchctl", "list", _MCP_LABEL], capture_output=True, text=True
    )
    return r.returncode == 0


def _merge_mcp_config(config_path: "Path", entry: dict) -> str:
    import json

    if config_path.exists():
        try:
            config = json.loads(config_path.read_text())
        except json.JSONDecodeError as exc:
            return f"SKIP — parse error: {exc}"
    else:
        config = {}

    config.setdefault("mcpServers", {})
    existing = config["mcpServers"].get(_SERVER_NAME)
    config["mcpServers"][_SERVER_NAME] = entry
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(json.dumps(config, indent=2) + "\n")

    if existing == entry:
        return "already up to date"
    if existing is None:
        return "added"
    return "updated"


def _write_client_configs(entry: dict) -> None:
    from pathlib import Path

    targets = [
        ("Cursor", Path.home() / ".cursor" / "mcp.json"),
        (
            "Claude Desktop",
            Path.home()
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json",
        ),
    ]
    for client, path in targets:
        action = _merge_mcp_config(path, entry)
        mark = "✓" if action not in ("already up to date",) else "–"
        typer.echo(f"  {mark}  {client:<18} {action}")
        typer.echo(f"       {path}")


@_mcp_app.command("setup")
def _mcp_setup(
    host: str = typer.Option(_DEFAULT_HOST, "--host", help="SSE bind address"),
    port: int = typer.Option(_DEFAULT_PORT, "--port", help="SSE server port"),
    stdio: bool = typer.Option(
        False, "--stdio", help="Write subprocess (stdio) config instead of SSE service"
    ),
) -> None:
    """Install forgedb MCP server as a persistent SSE LaunchAgent (default) or stdio subprocess."""
    import sys
    from pathlib import Path

    venv_bin = Path(sys.executable).parent
    typer.echo(f"==> python:  {sys.executable}")

    if stdio:
        # stdio: Cursor spawns a subprocess; no LaunchAgent needed.
        sse_bin = venv_bin / "forgedb-server"
        if not sse_bin.exists():
            typer.echo(f"ERROR: {sse_bin} not found", err=True)
            raise typer.Exit(1)
        typer.echo(f"==> server:  {sse_bin}  (stdio)")
        typer.echo()
        typer.echo("── Write stdio config to clients ──")
        entry = {"command": str(sse_bin), "args": [], "env": {}}
        _write_client_configs(entry)
        typer.echo()
        typer.echo("Restart Cursor (Cmd-Q) so it picks up the new config.")
        return

    # SSE mode (default).
    sse_bin = venv_bin / "forgedb-server-sse"
    if not sse_bin.exists():
        typer.echo(f"ERROR: {sse_bin} not found — run: pip install -e .", err=True)
        raise typer.Exit(1)

    typer.echo(f"==> server:  {sse_bin}  (SSE on {host}:{port})")
    typer.echo()

    plist = _mcp_plist_path()
    plist.parent.mkdir(parents=True, exist_ok=True)
    plist.write_text(_mcp_plist_xml(host, port))
    typer.echo("── Install SSE service ──")
    typer.echo(f"  ✓  plist → {plist}")

    if _service_loaded():
        _launchctl("unload", str(plist))
    ok = _launchctl("load", str(plist))
    if ok:
        typer.echo("  ✓  service loaded (auto-starts on login, restarts on crash)")
        typer.echo(f"     log → {_mcp_log_path()}")
    else:
        typer.echo(f"  ✗  load failed — try: launchctl load {plist}")
    typer.echo()

    typer.echo("── Write SSE URL config to clients ──")
    _write_client_configs({"url": f"http://{host}:{port}/sse"})
    typer.echo()

    if ok:
        typer.echo(f"Server running at http://{host}:{port}/sse")
        typer.echo("Restart Cursor (Cmd-Q) to pick up the new URL if it changed.")

    raise typer.Exit(0 if ok else 1)


@_mcp_app.command("status")
def _mcp_status() -> None:
    """Show MCP service, active scope, gvproxy health, and port connections."""
    import json
    import re
    import subprocess

    loaded = _service_loaded()
    typer.echo(f"LaunchAgent  {_MCP_LABEL}: {'running' if loaded else 'not loaded'}")

    # ── scope ──────────────────────────────────────────────────────────────
    from forgedb.cloudkit import load_settings
    from forgedb.core.paths import SECRETS_DIR
    from forgedb.core.state import resolve_local_scope

    cfg = load_settings("default")
    active_scope = resolve_local_scope(cfg)
    typer.echo(f"\nLocal config scope: {active_scope}")
    if SECRETS_DIR.exists():
        for d in sorted(SECRETS_DIR.iterdir()):
            if not d.is_dir():
                continue
            n = sum(1 for f in d.glob("*.json") if not f.name.endswith(".meta.json"))
            mark = " ← active" if d.name == active_scope else " ← orphaned"
            typer.echo(f"  {d.name:25s}  {n:3d} blob(s){mark}")

    # ── gvproxy health ─────────────────────────────────────────────────────
    typer.echo("\ngvproxy health:")
    try:
        ri = subprocess.run(
            ["podman", "machine", "inspect"], capture_output=True, text=True, timeout=10
        )
        mi = json.loads(ri.stdout or "[]")
        active_port = str(mi[0].get("SSHConfig", {}).get("Port", "")) if mi else ""
        ps = subprocess.run(
            ["ps", "ax", "-o", "pid,args"], capture_output=True, text=True, timeout=10
        )
        stale, all_gv = [], 0
        for line in ps.stdout.splitlines():
            if "gvproxy" not in line:
                continue
            all_gv += 1
            m = re.search(r"-ssh-port\s+(\d+)", line)
            if m and active_port and m.group(1) != active_port:
                stale.append(line.strip()[:120])
        if not stale and all_gv <= 1:
            typer.echo(
                f"  OK — {all_gv} gvproxy process(es), active ssh-port={active_port}"
            )
        else:
            typer.echo(
                f"  WARNING: {all_gv} gvproxy processes, {len(stale)} stale (ssh-port≠{active_port})"
            )
            for s in stale:
                typer.echo(f"    {s}")
            typer.echo("  Fix: podman machine stop && podman machine start")
    except Exception as exc:
        typer.echo(f"  (could not check gvproxy: {exc})")

    # ── port connections ────────────────────────────────────────────────────
    r = subprocess.run(["netstat", "-anv"], capture_output=True, text=True)
    hits = [ln for ln in r.stdout.splitlines() if f".{_DEFAULT_PORT} " in ln]
    if hits:
        typer.echo(f"\nPort {_DEFAULT_PORT} connections ({len(hits)}):")
        for line in hits[:6]:
            typer.echo(f"  {line}")
    else:
        typer.echo(f"\nPort {_DEFAULT_PORT}: no connections found")

    log = _mcp_log_path()
    typer.echo(f"\nLog: {log}")
    if log.exists():
        lines = log.read_text(errors="replace").splitlines()
        typer.echo("  (last 5 lines)")
        for ln in lines[-5:]:
            typer.echo(f"  {ln}")


@_mcp_app.command("uninstall")
def _mcp_uninstall(
    stdio: bool = typer.Option(
        False, "--stdio", help="Revert client configs to stdio after uninstalling"
    ),
) -> None:
    """Stop and remove the MCP SSE LaunchAgent."""
    import sys
    from pathlib import Path

    plist = _mcp_plist_path()
    if _service_loaded():
        _launchctl("unload", str(plist))
        typer.echo("  ✓  service unloaded")
    else:
        typer.echo("  –  service was not loaded")

    if plist.exists():
        plist.unlink()
        typer.echo(f"  ✓  plist removed ({plist})")
    else:
        typer.echo(f"  –  plist not found ({plist})")

    if stdio:
        typer.echo()
        typer.echo("── Revert client configs to stdio ──")
        venv_bin = Path(sys.executable).parent
        sse_bin = venv_bin / "forgedb-server"
        _write_client_configs({"command": str(sse_bin), "args": [], "env": {}})
        typer.echo()
        typer.echo("Restart Cursor (Cmd-Q) and Claude Desktop to reconnect via stdio.")


@_mcp_app.command("logs")
def _mcp_logs(
    limit: int = typer.Option(
        50, "--limit", "-n", help="Show the N most recent log lines"
    ),
    follow: bool = typer.Option(
        False, "--follow", "-f", help="Follow the log (like tail -f)"
    ),
) -> None:
    """Print (or follow) the MCP server log."""
    import subprocess

    log = _mcp_log_path()
    if not log.exists():
        typer.echo(f"Log not found: {log}")
        raise typer.Exit(1)
    cmd = ["tail", f"-n{limit}"]
    if follow:
        cmd.append("-f")
    cmd.append(str(log))
    subprocess.run(cmd)


@app.command("quota", rich_help_panel="System")
def _quota(
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
    cloud: str = typer.Option(
        "all", "--cloud", "-c", help="Cloud to check: azure | aws | gcp | all."
    ),
) -> None:
    """Check cloud shared-resource quotas (VNets, subnet groups, parameter groups, etc.).

    Reports current usage vs limits for the shared infrastructure forgedb creates.
    Only uses count/aggregate API calls — no full resource detail fetches.
    See docs/cloud-resource-limits.md for the full list of tracked resources.
    """
    import sys as _sys
    import os as _os

    if ck_profile and ck_profile != "default":
        _os.environ["CLOUDKIT_PROFILE"] = ck_profile
    from forgedb.clouds.quota import run_audit

    ok = run_audit(cloud=cloud)
    if not ok:
        _sys.exit(1)


@app.command("rename", rich_help_panel="Instance")
def _rename(
    server: str = typer.Argument(
        ..., help="Current server / container name (key in the local secrets store)"
    ),
    new_name: str = typer.Argument(..., help="New server / container name (new-style)"),
    old_scope: str = typer.Option(
        "", "--old-scope", help="Scope that holds the current secret"
    ),
    new_scope: str = typer.Option(
        "", "--new-scope", help="Scope to write the renamed secret into"
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Rename a local container, its data volume, and its secret to new-style naming.

    Handles volume migration (export → import), container recreation preserving
    all flags (--privileged, --cpus, --hostname, port bindings), secret move,
    and automatic OS-user restoration for DB2 / Informix.

    Both --old-scope and --new-scope default to the active local config scope.
    """
    from forgedb.cloudkit import load_settings
    from forgedb.core.rename import rename_container
    from forgedb.core.state import resolve_local_scope

    default_scope = resolve_local_scope(load_settings(ck_profile))
    rename_container(
        old_name=server,
        new_name=new_name,
        old_scope=old_scope or default_scope,
        new_scope=new_scope or default_scope,
    )


# ── Scope management ─────────────────────────────────────────────────────────

_scope_app = typer.Typer(
    cls=_OrderedGroup,
    no_args_is_help=True,
    help="Manage the local conn_blob storage scope (~/.forgedb2/secrets/<scope>/).",
)
app.add_typer(_scope_app, name="scope", rich_help_panel="Config")


@_scope_app.command("status")
def _scope_status(
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Show the active local scope, blob counts per scope, and any orphaned scopes.

    Local scope comes from app.config_secret_scope in the cloudkit profile (default: 'forgedb').
    Databricks push scope comes from databricks.secret_scope (separate concern).
    Blobs in any non-active scope are orphaned — use 'forgedb scope migrate' to consolidate.
    """
    from forgedb.cloudkit import load_settings
    from forgedb.core.maintenance import scope_status
    from forgedb.core.state import resolve_local_scope, resolve_databricks_scope

    cfg = load_settings(ck_profile)
    report = scope_status(resolve_local_scope(cfg), resolve_databricks_scope(cfg))
    typer.echo(
        f"Local config scope : {report['active_scope']}  (app.config_secret_scope in '{ck_profile}')"
    )
    typer.echo(
        f"Databricks scope   : {report['databricks_scope']}  (databricks.secret_scope in '{ck_profile}')"
    )
    typer.echo(f"Secrets dir        : {report['secrets_dir']}")
    typer.echo("")

    if not report["scopes"]:
        typer.echo("(no secrets directory)")
        return

    for s in report["scopes"]:
        marker = (
            " ← active" if s["active"] else " ← ORPHANED (run: forgedb scope migrate)"
        )
        typer.echo(f"  {s['scope']:25s}  {s['blobs']:3d} blob(s){marker}")


@_scope_app.command("migrate")
def _scope_migrate(
    from_scope: str = typer.Argument(..., help="Source scope to migrate from"),
    to_scope: str = typer.Option(
        "", "--to", help="Destination scope (default: active scope from profile)"
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Show what would move without writing"
    ),
    delete_src: bool = typer.Option(
        False, "--delete-src", help="Delete source blob after successful copy"
    ),
) -> None:
    """Move all blobs from FROM_SCOPE to TO_SCOPE, remapping keyring entries.

    Safe to re-run (skips blobs that already exist in TO_SCOPE).
    """
    from forgedb.cloudkit import load_settings
    from forgedb.core.maintenance import scope_migrate
    from forgedb.core.state import resolve_local_scope

    cfg = load_settings(ck_profile)
    dst = to_scope or resolve_local_scope(cfg)
    try:
        result = scope_migrate(from_scope, dst, dry_run=dry_run, delete_src=delete_src)
    except (ValueError, FileNotFoundError) as exc:
        typer.echo(f"[error] {exc}", err=True)
        raise typer.Exit(1)

    for a in result["actions"]:
        if a["action"] == "skip":
            typer.echo(f"  skip  {a['name']}  ({a['reason']})")
        else:
            typer.echo(
                f"  {'[dry] ' if dry_run else ''}move  {from_scope}/{a['name']}  →  {dst}/{a['name']}"
            )
    action = "would move" if dry_run else "moved"
    typer.echo(
        f"\n==> {action} {result['moved']} blob(s), skipped {result['skipped']}  ({from_scope} → {dst})"
    )
    if result["source_retained"]:
        typer.echo(
            f"    Source blobs still in {from_scope!r}. Re-run with --delete-src to remove them."
        )


_host_app = typer.Typer(
    cls=_OrderedGroup,
    no_args_is_help=True,
    help="Host capability / resource introspection.",
)
app.add_typer(_host_app, name="host", rich_help_panel="System")


@_host_app.command("capability")
def _host_capability(
    connection: str = typer.Argument(
        help="Podman connection name or local backend target "
        "(e.g. forgedb-lima-rosetta2-podman, fancystreet).",
    ),
) -> None:
    """Print the widest deployment capability slug for a Podman host.

    Unlike `host deployment` (native tier for multi-arch engines), this reports
    the fullest tier the host can run: the rosetta2 Lima host always reports
    linux_amd64_rosetta_lima because it can run amd64 images via Rosetta.

    Examples:
      forgedb host capability forgedb-lima-rosetta2-podman   # -> linux_amd64_rosetta_lima
      forgedb host capability fancystreet                    # -> linux_amd64
    """
    from forgedb.container.introspect import capability_slug

    try:
        typer.echo(capability_slug(connection))
    except Exception as exc:
        typer.echo(f"[error] {exc}", err=True)
        raise typer.Exit(1)


@_host_app.command("deployment")
def _host_deployment(
    connection: str = typer.Argument(
        "",
        help="Podman connection name or local backend target. Omit for the active local backend.",
    ),
) -> None:
    """Print the native deployment slug for a Podman host or local target.

    Examples:
      forgedb host deployment lima-rosetta2-podman
      forgedb host deployment fancystreet
      forgedb host deployment
    """
    from forgedb.container.introspect import deployment_slug

    try:
        typer.echo(deployment_slug(connection))
    except Exception as exc:
        typer.echo(f"[error] {exc}", err=True)
        raise typer.Exit(1)


@_host_app.command("ram")
def _host_ram(
    connection: str = typer.Argument(help="Podman connection name (e.g. fancystreet, forgedb-lima-rosetta2-podman)."),
) -> None:
    """Print total host RAM in GiB via the Podman socket.

    Exits non-zero with no stdout on failure so callers can use
    `|| fallback=0` safely.

    Example:
      forgedb host ram fancystreet
    """
    import subprocess

    from forgedb.container.introspect import host_ram_gb

    try:
        typer.echo(host_ram_gb(connection))
    except subprocess.CalledProcessError as exc:
        typer.echo(f"[error] {exc}", err=True)
        raise typer.Exit(1)
    except Exception as exc:
        typer.echo(f"[error] {exc}", err=True)
        raise typer.Exit(1)


@_host_app.command("min-ram")
def _host_min_ram(
    db_type: str = typer.Argument(help="Engine type (e.g. db2, mysql, postgresql)."),
) -> None:
    """Print the per-engine local_min_ram_gb floor from engines.yaml.

    Example:
      forgedb host min-ram db2
    """
    from forgedb.container.introspect import host_min_ram_gb

    try:
        typer.echo(host_min_ram_gb(db_type))
    except Exception as exc:
        typer.echo(f"[error] {exc}", err=True)
        raise typer.Exit(1)


_setup_app = typer.Typer(
    cls=_OrderedGroup,
    no_args_is_help=True,
    help="Environment setup — local workstation (macOS / Ubuntu) and remote Podman hosts.",
)
app.add_typer(_setup_app, name="setup", rich_help_panel="System")


@_setup_app.command("aliases")
def _system_aliases() -> None:
    """Print recommended shell aliases for the dual Lima VM setup."""
    from forgedb.system import step_aliases

    step_aliases()


@_setup_app.command("auth")
def _system_auth() -> None:
    """Check cloud CLI authentication status (az, aws, gcloud, databricks)."""
    from forgedb.system import step_auth

    step_auth()
    print()


@_setup_app.command("check")
def _system_check() -> None:
    """Read-only status report: container runtime, cloud CLIs, DB clients, auth."""
    from forgedb.system import run_check

    run_check()


@_setup_app.command("local")
def _system_setup_local() -> None:
    """Auto-detect local host setup. macOS installs via Homebrew; Ubuntu prints apt/curl hints."""
    from forgedb.system import run_setup, setup_local_lima

    run_setup(show_verification_commands=False)
    if platform.system() == "Darwin":
        setup_local_lima()


@_setup_app.command("local-osx")
def _system_setup() -> None:
    """Check and offer to brew-install missing tools on macOS (runtime, CLIs, DB clients)."""
    from forgedb.system import run_setup

    run_setup()


@_setup_app.command("local-lima")
def _system_setup_local_lima() -> None:
    """Create/refresh the local Lima VZ Podman backend (macOS)."""
    from forgedb.system import setup_local_lima

    setup_local_lima()


@_setup_app.command("local-lima-reset")
def _system_reset_local_lima() -> None:
    """Delete and recreate the Lima Rosetta2 Podman VM (macOS)."""
    from forgedb.system import reset_local_lima

    reset_local_lima()


@_setup_app.command("save-images-local")
def _system_save_images_local(
    target: str = typer.Option(
        "",
        "--target",
        help=(
            "Local target to read images from: native-podman (Linux) | "
            "lima-rosetta2-podman (macOS default) | lima-qemu-podman."
        ),
    ),
) -> None:
    """Save local Podman images into ~/.forgedb2/image-cache."""
    from forgedb.system import save_images_local

    save_images_local(target)


@_setup_app.command("setup-remote")
def _local_setup_remote(
    host: str = typer.Argument(..., help="Remote hostname or IP address."),
    user: str = typer.Option("", "--user", "-u", help="SSH username (default: $USER)."),
    key: str = typer.Option("", "--key", "-i", help="SSH private key path."),
    rootful: bool = typer.Option(
        True,
        "--rootful/--rootless",
        help="Enable rootful Podman socket (required for "
        "DB2/Informix). Default: rootful.",
    ),
    uid: int = typer.Option(1000, "--uid", help="Remote UID for rootless socket path."),
    skip_install: bool = typer.Option(
        False,
        "--skip-install",
        help="Skip package install (only enable socket + register connection).",
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile (for user prefix)."
    ),
    maven_proxy: str = typer.Option(
        "",
        "--maven-proxy",
        help="Maven repo URL for Spark JAR downloads on "
        "this VM (e.g. an internal proxy). Stored as "
        "config data on the vmp secret and injected as "
        "FORGEDB_MAVEN_REPO at provision time. Omit to "
        "use public Maven Central.",
    ),
) -> None:
    """Install Podman on a remote VM and register it as a vmp secret.

    Supports Ubuntu/Debian and Fedora/RHEL/Rocky/AlmaLinux.  Creates a
    ``vmp`` secret in ``~/.forgedb2/secrets/<scope>/`` so the host can be
    referenced by name in subsequent commands:

        forgedb mysql podman setup --vm <secret-name>

    All remote Podman hosts must be registered via this command before use.
    Raw ``--host`` arguments are no longer accepted by ``podman setup``.

    Examples:\n
      forgedb setup setup-remote 10.0.1.42 --user ubuntu --key ~/.ssh/id_rsa\n
      forgedb setup setup-remote myvm.internal
    """
    from forgedb.cloudkit.identity import discover_user_prefix
    from forgedb.container.remote_setup import register_remote_host

    cfg = load_settings(ck_profile)
    scope_val = getattr(getattr(cfg, "app", None), "secret_scope", "") or "forgedb"

    blob = register_remote_host(
        host,
        scope=scope_val,
        user_prefix=discover_user_prefix(cfg),
        user=user,
        key_path=key,
        rootful=rootful,
        uid=uid,
        skip_install=skip_install,
        maven_proxy=maven_proxy,
    )
    vm_instance_id = blob["instance_id"]
    typer.echo(f"\n  VM secret:  {vm_instance_id}")
    typer.echo(f"  Use with:   forgedb <engine> podman setup --vm {vm_instance_id}")


@_setup_app.command("connect")
def _local_connect(
    name: str = typer.Argument(
        "", help="Connection name or slug (partial match). Omit to pick interactively."
    ),
) -> None:
    """Open an interactive SSH session to a registered remote Podman VM.

    Looks up rootful SSH connections from 'podman system connection list',
    matches by name or slug prefix, and execs SSH directly.

    Examples:\n
      forgedb setup connect\n
      forgedb setup connect robert-lee-p\n
      forgedb setup connect robert-lee-podman-vm-vm-centralus-1779930836
    """
    import json
    import os
    import subprocess
    from urllib.parse import urlparse

    result = subprocess.run(
        ["podman", "system", "connection", "list", "--format", "json"],
        capture_output=True,
        text=True,
        check=True,
    )
    conns = json.loads(result.stdout or "[]")

    # Keep only rootful SSH connections (/run/podman/ path, ssh:// scheme).
    rootful = [
        c
        for c in conns
        if c.get("URI", "").startswith("ssh://") and "/run/podman/" in c.get("URI", "")
    ]

    if not rootful:
        raise SystemExit(
            "No rootful SSH connections found. Run 'forgedb setup setup-remote' first."
        )

    # Match by name or slug prefix if provided.
    if name:
        matched = [
            c for c in rootful if c["Name"].startswith(name) or name in c["Name"]
        ]
        if not matched:
            avail = [c["Name"] for c in rootful]
            raise SystemExit(f"No connection matching {name!r}. Available: {avail}")
        chosen = matched[0]
    elif len(rootful) == 1:
        chosen = rootful[0]
    else:
        typer.echo("Available remote VMs:")
        for i, c in enumerate(rootful):
            typer.echo(f"  {i + 1}) {c['Name']}")
        pick = typer.prompt("Choice", default="1")
        chosen = rootful[int(pick) - 1]

    uri = urlparse(chosen["URI"])  # ssh://user@host:port/run/podman/podman.sock
    user = uri.username or os.environ.get("USER", "azureuser")
    host = uri.hostname or ""
    port = uri.port or 22
    identity = chosen.get("Identity", "")

    ssh_cmd = [
        "ssh",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ServerAliveInterval=30",
        "-p",
        str(port),
    ]
    if identity:
        ssh_cmd += ["-i", identity]
    ssh_cmd.append(f"{user}@{host}")

    typer.echo(f"==> Connecting to {chosen['Name']} ({user}@{host}:{port})")
    os.execvp("ssh", ssh_cmd)  # replaces this process — no return


@_setup_app.command("verify-remote")
def _local_verify_remote(
    host: str = typer.Argument(..., help="Remote hostname or IP address."),
    user: str = typer.Option("", "--user", "-u", help="SSH username (default: $USER)."),
    key: str = typer.Option("", "--key", "-i", help="SSH private key path."),
) -> None:
    """Check Podman version and socket status on a remote host."""
    from forgedb.container.remote_setup import verify_remote

    info = verify_remote(host, user=user or None, key_path=key or None)
    typer.echo(f"Host:          {info['host']}")
    typer.echo(f"Podman:        {info['version']}")
    typer.echo(f"Socket path:   {info['socket_path']}")
    typer.echo(f"Socket active: {info['socket_active']}")


@app.command("rm", rich_help_panel="Instance")
def _rm(
    name: str = typer.Argument(
        ..., help="instance_id, podman_container name, or VM secret name."
    ),
    delete_secret: bool = typer.Option(
        True,
        "--delete-secret/--keep-secret",
        help="Remove the local conn blob and stored credentials after teardown.",
    ),
    scope: str = typer.Option(
        "",
        "--scope",
        show_default=False,
        help="Local secrets scope (default: from cloudkit profile).",
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Remove a forgedb resource by name (cloud DB, local/remote Podman, or VM)."""
    from forgedb.core.rm import remove_resource
    from forgedb.core.state import resolve_local_scope

    cfg = load_settings(ck_profile)
    remove_resource(
        name,
        cfg,
        scope=scope or resolve_local_scope(cfg),
        delete_secret=delete_secret,
    )


@app.command("prune", rich_help_panel="Instance")
def _reap(
    local: bool = typer.Option(
        True, "--local/--no-local", help="Scan local conn blobs for expired resources."
    ),
    cloud: list[str] = typer.Option(
        [], "--cloud", help="Cloud to scan: azure | aws | gcp. Repeatable."
    ),
    execute: bool = typer.Option(
        False, "--execute", help="Actually tear down expired resources."
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt."),
    expired_only: bool = typer.Option(
        False,
        "--expired",
        help="Only show resources whose RemoveAfter date is "
        "in the past. Default shows ALL managed_by=forgedb "
        "cloud resources regardless of TTL.",
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Find and optionally tear down forgedb cloud resources.

    By default all managed_by=forgedb instances are shown (including orphaned ones
    with no removeafter label).  Use --expired to restrict to only those whose
    RemoveAfter date has passed.
    """
    from forgedb.clouds.reap import run_reap

    cfg = load_settings(ck_profile)
    run_reap(
        cfg,
        local=local,
        clouds=list(cloud),
        execute=execute,
        yes=yes,
        managed_only=not expired_only,
    )


@app.command("recover", rich_help_panel="Instance")
def _recover(
    server: str = typer.Argument(..., help="Server / instance name to recover."),
    cloud: str = typer.Argument(..., help="Cloud provider: gcp | aws | azure."),
    scope: str = typer.Option("forgedb", "--scope", help="Local secrets scope."),
    engine: str = typer.Option(
        "", "--engine", help="Override engine detection (mysql|postgres|sqlserver)."
    ),
    catalog: str = typer.Option(
        "",
        "--catalog",
        help="Database / catalog name.  Discovered from labels when omitted.",
    ),
    dba_only: bool = typer.Option(
        False, "--dba-only", help="Reset admin password only; skip LFC user rotation."
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Reconstruct a lost conn blob from an existing cloud resource.

    Queries the cloud API to discover the host, engine, and region, resets
    the admin password, and automatically rotates all LFC user passwords
    (lfc_user, lfc_user_public, lfc_user_png) in a single step.

    Use --dba-only to reset only the admin password and skip LFC rotation
    (useful if the database port is not yet reachable from this machine).

    Example
    -------
      forgedb recover my-instance-1234 gcp
    """
    from forgedb.clouds.recover import recover_server

    cfg = load_settings(ck_profile)
    recover_server(
        server,
        cloud,
        cfg,
        scope=scope,
        engine_override=engine,
        catalog=catalog,
        dba_only=dba_only,
    )


@app.command("reconfigure", rich_help_panel="Instance")
def _reconfigure(
    server: str = typer.Argument(
        ..., help="Server / instance name (must have a stored conn blob)."
    ),
    scope: str = typer.Option("forgedb", "--scope", help="Local secrets scope."),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Re-run configure() against an existing cloud instance.

    Reads the stored conn blob, extracts all configure() arguments, and calls
    profile.configure() — the same function used during initial create.  Safe
    to re-run at any time: creates missing users, catalogs, schema objects, and
    sample data, leaving anything already present untouched.

    Examples
    --------
      forgedb reconfigure my-instance-1234
      forgedb reconfigure my-instance-1234 --scope forgedb
    """
    from forgedb.clouds.reconfigure import reconfigure_server

    cfg = load_settings(ck_profile)
    reconfigure_server(server, cfg, scope=scope)


@app.command("recreate", rich_help_panel="Instance")
def _recreate(
    server: str = typer.Argument(
        ..., help="Server / instance name (conn blob must still exist locally)."
    ),
    scope: str = typer.Option("forgedb", "--scope", help="Local secrets scope."),
    epoch_pin: str = typer.Option(
        "", "--epoch", help="Override epoch (derived from server name when omitted)."
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Re-provision a lost cloud resource, preserving the original credentials.

    The stored conn blob must still exist locally.  All passwords (DBA and LFC
    users) are preserved from the local secrets store before re-provisioning,
    so the new instance is configured with the exact same credentials as the
    original.

    Examples
    --------
      forgedb recreate my-instance-1234 --cloud gcp
      forgedb recreate my-instance-1234 --epoch 1234
    """
    from forgedb.clouds.recreate import recreate_server

    cfg = load_settings(ck_profile)
    recreate_server(server, cfg, scope=scope, epoch_pin=epoch_pin)


@app.command("list", rich_help_panel="Inspect")
def _list_secrets(
    scope: str = typer.Option(
        "", "--scope", help="Local secrets scope (default: from cloudkit profile)."
    ),
    vm: str = typer.Option(
        "", "--vm", help="Filter to secrets for this remote VM (empty = local)"
    ),
    db_type: str = typer.Option(
        "", "--db-type", help="Filter by db_type (e.g. mysql, postgres, oracle)"
    ),
    newest: bool = typer.Option(
        False, "--newest", help="Print only the most recently modified matching secret"
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """List local forgedb secrets, optionally filtered by connection or db_type.

    Outputs one secret name per line. Use --newest to get the single most recently
    modified match (useful after 'setup' to find what was just provisioned).
    """
    from forgedb.core import local_secrets as lsec
    from forgedb.sqlcli import _default_scope

    resolved_scope = scope or _default_scope(ck_profile)
    if not resolved_scope:
        raise SystemExit(
            "error: --scope required (or set app.secret_scope in cloudkit profile)"
        )

    scope_dir = lsec._scope_dir(resolved_scope)
    is_remote = bool(vm)
    candidates: list[tuple[float, str]] = []

    for f in scope_dir.glob("*.json"):
        if f.name.endswith(".meta.json"):
            continue
        try:
            import json

            blob = json.loads(f.read_text())
            if db_type and blob.get("db_type", "").casefold() != db_type.casefold():
                continue
            pvm = blob.get("parent_vm") or (blob.get("reachability") or {}).get(
                "parent_vm", ""
            )
            if is_remote and pvm != vm:
                continue
            if not is_remote and pvm:
                continue
            candidates.append((f.stat().st_mtime, f.stem))
        except Exception:
            pass

    candidates.sort(reverse=True)
    if newest:
        if candidates:
            print(candidates[0][1])
    else:
        for _, name in sorted(candidates, key=lambda x: x[1]):
            print(name)


@app.command("connect", rich_help_panel="Inspect")
def _sqlcli(
    server: str = typer.Argument(
        ..., help="Server / container / instance_id / VM name"
    ),
    username: str | None = typer.Option(
        None, "--user", "-u", help="Named user from secret's users dict"
    ),
    dba: bool = typer.Option(False, "--dba", help="Connect using DBA credentials"),
    ping: str | None = typer.Option(
        None, "--ping", help="Run connectivity check; print this value on success"
    ),
    cli: bool = typer.Option(
        False, "--cli", help="Use native host client (mysql/psql/sqlcmd/sqlplus/db2)"
    ),
    container: bool = typer.Option(
        False, "--container", help="Use DB client inside the running Podman container"
    ),
    scope: str = typer.Option(
        "", "--scope", help="Local secrets scope (default: from cloudkit profile)."
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
    catalog: str = typer.Option(
        "",
        "--catalog",
        show_default=False,
        help=(
            "Override the database/catalog to connect to "
            "(e.g. --catalog master to bypass a broken default catalog)."
        ),
    ),
) -> None:
    """Open an interactive DB session from a local forgedb secret, or ping with --ping 1."""
    from forgedb.sqlcli import run

    run(
        key=server,
        username=username,
        dba=dba,
        cli=cli,
        container=container,
        scope=scope,
        ck_profile=ck_profile,
        ping_value=ping,
        catalog=catalog,
    )


@app.command("audit", rich_help_panel="Inspect")
def _audit(
    server: str = typer.Argument(
        ..., help="Server / container name (key in the local secrets store)"
    ),
    scope: str = typer.Option(
        "", "--scope", help="Local secrets scope (default: from cloudkit profile)."
    ),
    idle_hours: int = typer.Option(
        1, "--idle-hours", help="Flag idle connections older than N hours"
    ),
    long_secs: int = typer.Option(
        60, "--long-secs", help="Flag active queries longer than N seconds"
    ),
    trust: list[str] = typer.Option(
        [],
        "--trust",
        help="Trusted IP prefix to exclude from external-IP check (repeatable)",
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Run a security audit against a PostgreSQL database from a local forgedb secret.

    Connects as the DBA user and checks for suspicious connections, privilege
    misuse, stale credentials, replication slot lag, and more.

    Example:

        forgedb audit jouzerai9oon4moh-azure-pg.postgres.database.azure.com --scope lfcddemo
    """
    from forgedb.core import local_secrets as lsec
    from forgedb.dbkit.audit import run_audit_from_secret
    from forgedb.sqlcli import _default_scope  # type: ignore[attr-defined]

    resolved_scope = scope or _default_scope()
    if not resolved_scope:
        raise typer.Exit(
            typer.echo(
                "error: --scope required (or set app.secret_scope in cloudkit profile)",
                err=True,
            )
            or 1
        )

    secret = lsec.read(resolved_scope, server)
    if not isinstance(secret, dict):
        typer.echo(
            f"error: secret '{server}' not found in scope '{resolved_scope}'", err=True
        )
        raise typer.Exit(1)

    run_audit_from_secret(
        secret,
        idle_threshold_hours=idle_hours,
        long_query_threshold_secs=long_secs,
        trusted_cidrs=list(trust) or None,
    )


@app.command("replication", rich_help_panel="Lakeflow")
def _repl(
    server: str = typer.Argument(
        ..., help="Server / instance name (key in the local secrets store)"
    ),
    scope: str = typer.Option(
        "", "--scope", help="Local secrets scope (default: from cloudkit profile)."
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Run a replication status report against a database from a local forgedb secret.

    Checks CDC/CT lag (SQL Server) or replication slot / WAL sender health
    (PostgreSQL).  Connects as the DBA user.

    Example:

        forgedb replication choo9chu-sq.database.windows.net --scope lfcddemo
        forgedb replication jouzerai9oon4moh-azure-pg.postgres.database.azure.com --scope lfcddemo
    """
    from forgedb.core import local_secrets as lsec
    from forgedb.dbkit.repl import run_repl_from_secret
    from forgedb.sqlcli import _default_scope  # type: ignore[attr-defined]

    resolved_scope = scope or _default_scope()
    if not resolved_scope:
        raise typer.Exit(
            typer.echo(
                "error: --scope required (or set app.secret_scope in cloudkit profile)",
                err=True,
            )
            or 1
        )

    secret = lsec.read(resolved_scope, server)
    if not isinstance(secret, dict):
        typer.echo(
            f"error: secret '{server}' not found in scope '{resolved_scope}'", err=True
        )
        raise typer.Exit(1)

    run_repl_from_secret(secret)


@app.command("whoami", rich_help_panel="System")
def _whoami() -> None:
    """Verify auth across Azure, Databricks, GCP, and AWS."""
    from forgedb.cloudkit.whoami import main as _main

    _main()


@app.command("push", rich_help_panel="Lakeflow")
def _push(
    server: str = typer.Argument(
        ..., help="Server / instance name (key in the local secrets store) to push."
    ),
    scope: str = typer.Option("forgedb", "--scope", help="Local secrets scope."),
    target: str = typer.Option(
        "databricks", help="Push target: databricks, aws, or gcp."
    ),
    databricks_scope: str = typer.Option(
        "",
        "--databricks-scope",
        "-d",
        help="Databricks secret scope to push into. "
        "Defaults to cfg.databricks.secret_scope.",
    ),
    connection_name: str = typer.Option(
        "",
        "--connection-name",
        "-c",
        help="Override the UC connection name. "
        "Default: {name}-{provider}-{db_type}-{access}. "
        "For routed blobs becomes the prefix for "
        "{connection_name}-public / -{png}.",
    ),
    force: bool = typer.Option(False, "--force", help="Push even if already in sync."),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Push a local conn blob to Databricks secrets and create the UC connection."""
    from forgedb.core import push as _push_mod

    cfg = load_settings(ck_profile)
    _push_mod.push(
        cfg,
        scope,
        server,
        target,
        connection_name=connection_name,
        databricks_scope=databricks_scope,
        force=force,
    )


@app.command("push-all", rich_help_panel="Lakeflow")
def _push_all(
    scope: str = typer.Option("forgedb", "--scope", help="Local secrets scope."),
    target: str = typer.Option(
        "databricks", help="Push target: databricks, aws, or gcp."
    ),
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
) -> None:
    """Push all changed local conn blobs in scope to Databricks (or another target)."""
    from forgedb.core import push as _push_mod

    cfg = load_settings(ck_profile)
    pushed = _push_mod.push_all(cfg, scope, target)
    if pushed:
        print(f"==> [push-all] pushed {len(pushed)} secret(s): {', '.join(pushed)}")
    else:
        print("==> [push-all] all secrets already in sync")


# ── forgedb vm — cloud VM lifecycle (compute layer only) ─────────────────────

_vm_app = typer.Typer(
    cls=_OrderedGroup,
    no_args_is_help=True,
    help="Provision plain VMs with Podman for remote container hosting.",
)
app.add_typer(_vm_app, name="vm", rich_help_panel="System")

_vm_azure_app = typer.Typer(
    cls=_OrderedGroup, no_args_is_help=True, help="Plain Ubuntu VM + Podman on Azure."
)
_vm_app.add_typer(_vm_azure_app, name="azure")


@_vm_azure_app.command("setup")
def _vm_azure_setup(
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
    epoch_pin: str = typer.Option("", "--epoch", show_default=False),
    size: str = typer.Option("lowest", "--size", help="free|lowest|xs|s|m|l"),
    cpu: int = typer.Option(0, "--cpu", help="Override vCores (0 = use size)"),
    ram: int = typer.Option(0, "--ram", help="Override RAM GB (0 = use size)"),
    disk: int = typer.Option(
        128,
        "--disk",
        help="OS disk size in GB (default 128; 30 GB is too small for all engines)",
    ),
    extra_cidrs: str = typer.Option(
        "",
        "--extra-cidrs",
        show_default=False,
        help="Additional firewall CIDRs (comma-separated).",
    ),
) -> None:
    """Provision an Azure Ubuntu VM and install Podman (no database)."""
    from forgedb.providers import vm_azure

    cfg = load_settings(ck_profile)
    vm_azure.setup(
        cfg,
        epoch_pin=epoch_pin,
        size=size,
        cpu=cpu,
        ram_gb=ram,
        disk_gb=disk,
        additional_cidrs=extra_cidrs,
    )


@_vm_azure_app.command("teardown")
def _vm_azure_teardown(
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
    server: str = typer.Option(
        "",
        "--server",
        show_default=False,
        help="VM name from 'forgedb vm list'. Omit to use the current epoch's VM.",
    ),
    epoch_pin: str = typer.Option("", "--epoch", show_default=False),
) -> None:
    """Delete the Azure VM, NIC, and public IP."""
    from forgedb.providers import vm_azure

    cfg = load_settings(ck_profile)
    vm_azure.teardown(cfg, epoch_pin=epoch_pin, server=server)


_vm_gcp_app = typer.Typer(
    cls=_OrderedGroup,
    no_args_is_help=True,
    help="Plain Ubuntu VM + Podman on GCP (Compute Engine via cloudkit).",
)
_vm_app.add_typer(_vm_gcp_app, name="gcp")


@_vm_gcp_app.command("setup")
def _vm_gcp_setup(
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
    epoch_pin: str = typer.Option("", "--epoch", show_default=False),
    size: str = typer.Option("lowest", "--size", help="free|lowest|xs|s|m|l"),
    cpu: int = typer.Option(0, "--cpu", help="Override vCores (0 = use size)"),
    ram: int = typer.Option(0, "--ram", help="Override RAM GB (0 = use size)"),
    disk: int = typer.Option(
        128,
        "--disk",
        help="Boot disk size in GB (default 128; 30 GB is too small for all engines)",
    ),
    extra_cidrs: str = typer.Option(
        "",
        "--extra-cidrs",
        show_default=False,
        help="Additional firewall CIDRs (comma-separated).",
    ),
    image_family: str = typer.Option(
        "ubuntu-2404-lts-amd64",
        "--image-family",
        help="GCE image family in ubuntu-os-cloud (e.g. ubuntu-2204-lts).",
    ),
) -> None:
    """Provision a GCE Ubuntu VM and install Podman (no database)."""
    from forgedb.providers import vm_gcp

    cfg = load_settings(ck_profile)
    vm_gcp.setup(
        cfg,
        epoch_pin=epoch_pin,
        size=size,
        cpu=cpu,
        ram_gb=ram,
        disk_gb=disk,
        additional_cidrs=extra_cidrs,
        image_family=image_family,
    )


@_vm_gcp_app.command("teardown")
def _vm_gcp_teardown(
    ck_profile: str = typer.Option(
        "default", "--ck-profile", "-p", help="Cloudkit profile"
    ),
    server: str = typer.Option(
        "",
        "--server",
        show_default=False,
        help="VM name from 'forgedb vm list'. Omit to use the current epoch's VM.",
    ),
    epoch_pin: str = typer.Option("", "--epoch", show_default=False),
) -> None:
    """Delete the GCE instance and its firewall rules."""
    from forgedb.providers import vm_gcp

    cfg = load_settings(ck_profile)
    vm_gcp.teardown(cfg, epoch_pin=epoch_pin, server=server)


@_vm_app.command("list")
def _vm_list() -> None:
    """List all provisioned VMs (stored in ~/.forgedb2/secrets/<scope>/)."""
    from forgedb.core import local_secrets as lsec

    blobs = [
        b
        for _, b in lsec.list_all("forgedb")
        if isinstance(b, dict) and b.get("db_type") == "vmp"
    ]
    if not blobs:
        typer.echo("No VMs found. Run 'forgedb vm azure setup' to provision one.")
        return
    for b in blobs:
        podman = "podman" if b.get("podman") else "no-podman"
        typer.echo(
            f"  {b.get('instance_id', b.get('name', '?'))}  "
            f"cloud={b.get('cloud', '?')}  host={b.get('host', '?')}  {podman}"
        )


def main() -> None:
    app()


if __name__ == "__main__":
    main()

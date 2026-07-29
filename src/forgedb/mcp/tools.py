"""
forgedb.mcp.tools - data-driven MCP tool registry.

All setup_* / teardown_* / stop_* / start_* tools are generated from
forgedb.matrix.MATRIX. Engine-specific kwargs (mode for SQL Server, etc.)
are mapped from MatrixEntry capability flags.

Additional one-off tools (push / remove credentials, local Lima env, naming
preview) follow the original forgedb/tools.py layout.
"""
from __future__ import annotations

import asyncio
import contextlib
import importlib
import importlib.util
import io
import json
import pathlib
import sys
import time
from typing import Any, Callable

from mcp.server.fastmcp import Context

from forgedb.cloudkit import load_settings
from forgedb.core import push as forge_push
from forgedb.core.names import CONVENTION
from forgedb.core.state import resolve_local_scope, resolve_databricks_scope
from forgedb.engines import get_profile
from forgedb.matrix import MATRIX, MatrixEntry
from forgedb.container.runtime_identity import (
    CONNECTION_LIMA_QEMU_PODMAN,
    CONNECTION_LIMA_ROSETTA2_PODMAN,
)


# ── invocation harness ───────────────────────────────────────────────────────

async def _run(fn: Callable, label: str, profile: str, epoch_pin: str = "",
               ctx: Context | None = None, **kwargs: Any) -> str:
    """Load settings, dispatch to `fn(profile, cfg, epoch_pin, **kwargs)` off-thread."""
    args_summary = f"profile={profile}" + (f" epoch={epoch_pin}" if epoch_pin else "")
    if kwargs:
        args_summary += " " + " ".join(
            f"{k}={v}" for k, v in kwargs.items()
            if v not in (0, "", "lowest", "lts", False)
        )
    start_msg = f"[{label}] starting - {args_summary}"
    print(f"==> {start_msg}", file=sys.stderr, flush=True)
    if ctx is not None:
        await ctx.info(start_msg)
        if label.startswith("setup_") and not epoch_pin:
            await ctx.info(
                f"[{label}] no epoch_pin → reusing the stable per-scope epoch "
                "(same names; idempotent re-provision). Pass epoch_pin for a new instance."
            )
        await ctx.report_progress(0, 1)

    t0 = time.monotonic()
    try:
        cfg = load_settings(profile)
        result = await asyncio.to_thread(fn, cfg, epoch_pin, **kwargs)
        elapsed = time.monotonic() - t0
        done_msg = f"[{label}] done ({elapsed:.1f}s)"
        print(f"==> {done_msg}", file=sys.stderr, flush=True)
        if ctx is not None:
            await ctx.info(done_msg)
            await ctx.report_progress(1, 1)
        return json.dumps(result) if result is not None else "done"
    except Exception as exc:
        elapsed = time.monotonic() - t0
        # Detect structured OOM signal from container layer and return it as a
        # machine-readable JSON response (not an exception) so the agent's
        # retry loop can distinguish OOM from ordinary SQL/schema errors.
        with contextlib.suppress(Exception):
            oom_data = json.loads(str(exc))
            if isinstance(oom_data, dict) and oom_data.get("error") == "oom":
                oom_data.update({"label": label, "elapsed_s": round(elapsed, 1)})
                oom_msg = f"[{label}] OOM after {elapsed:.1f}s: {oom_data.get('hint', '')}"
                print(f"==> {oom_msg}", file=sys.stderr, flush=True)
                if ctx is not None:
                    await ctx.error(oom_msg)
                return json.dumps(oom_data)
        err = f"[{label}] ERROR after {elapsed:.1f}s: {exc}"
        print(f"==> {err}", file=sys.stderr, flush=True)
        if ctx is not None:
            await ctx.error(err)
        raise


def _bind_setup(entry: MatrixEntry) -> Callable:
    """Build an async tool function for one MATRIX (engine, cloud) setup."""
    provider = importlib.import_module(entry.provider_module)
    profile_obj = get_profile(entry.engine)
    label = f"setup_{entry.engine}_{entry.cloud}"

    def _build_kwargs(size, cpu, ram_gb, storage_gb, version, env,
                      sku_json, mode, mi_subnet_cidr, target, source,
                      create_json="", additional_cidrs="") -> dict[str, Any]:
        kw: dict[str, Any] = {
            "size": size, "cpu": cpu, "ram_gb": ram_gb, "version": version,
        }
        if entry.supports_env:
            kw["env"] = env
        if entry.supports_storage:
            kw["storage_gb"] = storage_gb
        if sku_json:
            kw["sku_json"] = sku_json
        if entry.supports_mode:
            kw["mode"] = mode
        if mi_subnet_cidr:
            kw["mi_subnet_cidr"] = mi_subnet_cidr
        if entry.supports_target:
            if target:
                kw["target"] = target
            if source:
                kw["source"] = source
        if create_json:
            kw["create_json"] = create_json
        if additional_cidrs and entry.supports_env:
            # additional_cidrs is only meaningful for cloud providers
            kw["additional_cidrs"] = additional_cidrs
        return kw

    def call(cfg, epoch_pin, **kw):
        return provider.setup(profile_obj, cfg, epoch_pin, **kw)

    _fn: Callable[..., Any]
    if entry.supports_env:
        # Cloud-managed provider: expose create_json and additional_cidrs.
        async def _fn_env(
            profile: str = "default", epoch_pin: str = "",
            size: str = "lowest", cpu: int = 0, ram_gb: int = 0,
            storage_gb: int = 0, version: str = "lts", env: str = "dev",
            sku_json: str = "", mode: str = "CT", mi_subnet_cidr: str = "",
            create_json: str = "", additional_cidrs: str = "",
            ctx: Context | None = None,
        ) -> str:
            kw = _build_kwargs(size, cpu, ram_gb, storage_gb, version, env,
                               sku_json, mode, mi_subnet_cidr, "", "", create_json,
                               additional_cidrs)
            return await _run(call, label, profile, epoch_pin, ctx=ctx, **kw)
        _fn = _fn_env
    elif entry.cloud == "azure_vm":
        # Azure VM provider: has NSG firewall rules so accepts additional_cidrs,
        # but no cloud API body (supports_env=False) and no target/source.
        async def _fn_azure_vm(
            profile: str = "default", epoch_pin: str = "",
            size: str = "lowest", cpu: int = 0, ram_gb: int = 0,
            storage_gb: int = 0, version: str = "lts", env: str = "dev",
            sku_json: str = "", mode: str = "CT", mi_subnet_cidr: str = "",
            additional_cidrs: str = "",
            ctx: Context | None = None,
        ) -> str:
            kw = _build_kwargs(size, cpu, ram_gb, storage_gb, version, env,
                               sku_json, mode, mi_subnet_cidr, "", "")
            if additional_cidrs:
                kw["additional_cidrs"] = additional_cidrs
            return await _run(call, label, profile, epoch_pin, ctx=ctx, **kw)
        _fn = _fn_azure_vm
    else:
        # Pure local provider (Podman): no cloud firewall, no body, no extra CIDRs.
        async def _fn_local(
            profile: str = "default", epoch_pin: str = "",
            size: str = "lowest", cpu: int = 0, ram_gb: int = 0,
            storage_gb: int = 0, version: str = "", env: str = "dev",
            sku_json: str = "", mode: str = "CT", mi_subnet_cidr: str = "",
            target: str = "", source: str = "", ref: str = "",
            ctx: Context | None = None,
        ) -> str:
            if ref and version:
                raise ValueError(
                    "--ref and --version are mutually exclusive: "
                    "pass ref for an ad-hoc image or version for a catalogued one, not both."
                )
            kw = _build_kwargs(size, cpu, ram_gb, storage_gb, version, env,
                               sku_json, mode, mi_subnet_cidr, target, source)
            if ref:
                kw["ref"] = ref
            return await _run(call, label, profile, epoch_pin, ctx=ctx, **kw)
        _fn = _fn_local

    _fn.__name__ = label
    _cidrs_doc = (
        "Pass additional_cidrs (space- or comma-separated) to allow extra IPs "
        "into the database firewall alongside the MCP server's /24."
    )
    _epoch_doc = (
        " Naming is deterministic and the epoch is STABLE per scope: omit "
        "epoch_pin to reuse the existing epoch — you get the SAME names and "
        "re-provisioning is idempotent (same container/instance). Pass a new "
        "epoch_pin to mint a fresh instance with new names. Call preview_db_name "
        "first to see the exact names that will be used."
    )
    _version_doc = (
        " The version arg accepts 'lts' (default), 'latest', or a specific "
        "version key (e.g. '8.0', '2022', '23ai'). Read the "
        "forgedb://engines/compatibility resource for the default image, the "
        "available version keys, and the exact image ref each one pulls."
    )
    _ref_doc = (
        " Pass ref to pull an ad-hoc image by full reference "
        "(e.g. docker.io/library/postgres:16.4). The tag is derived from the ref; "
        "untagged refs pull :latest. Mutually exclusive with version."
    ) if entry.cloud == "podman" else ""
    _fn.__doc__ = (
        f"Provision {entry.engine} on {entry.cloud}. "
        + ("Pass create_json to deep-merge raw API fields into the create body "
           "(advanced — any external resource IDs in create_json such as KMS keys, "
           "managed identities, VNet peering, or private DNS zones must already exist "
           "before calling this tool; see docs/cloud-resource-limits.md). "
           + _cidrs_doc
           if entry.supports_env else (_cidrs_doc if entry.cloud == "azure_vm" else ""))
        + _epoch_doc
        + _version_doc
        + _ref_doc
    )
    return _fn


def _bind_teardown(entry: MatrixEntry) -> Callable:
    provider = importlib.import_module(entry.provider_module)
    profile_obj = get_profile(entry.engine)
    label = f"teardown_{entry.engine}_{entry.cloud}"

    async def _fn(
        profile: str = "default", epoch_pin: str = "",
        delete_secret: bool = False,
        ctx: Context | None = None,
    ) -> str:
        kwargs: dict[str, Any] = {"delete_secret": delete_secret}

        def call(cfg, epoch_pin, **kw):
            return provider.teardown(profile_obj, cfg, epoch_pin, **kw)

        return await _run(call, label, profile, epoch_pin, ctx=ctx, **kwargs)

    _fn.__name__ = label
    _fn.__doc__ = f"Tear down {entry.engine} on {entry.cloud}."
    return _fn


def _bind_action(entry: MatrixEntry, action: str) -> Callable:
    provider = importlib.import_module(entry.provider_module)
    profile_obj = get_profile(entry.engine)
    label = f"{action}_{entry.engine}_{entry.cloud}"

    if action == "start" and entry.cloud == "podman":
        async def _fn_start(
            profile: str = "default", epoch_pin: str = "",
            version: str = "lts", target: str = "",
            ram_gb: int = 0,
            ctx: Context | None = None,
        ) -> str:
            def call(cfg, ep, **_):
                return provider.start(profile_obj, cfg, ep,
                                      version=version, target=target, ram_gb=ram_gb)
            return await _run(call, label, profile, epoch_pin, ctx=ctx,
                              version=version, target=target, ram_gb=ram_gb)
        _fn: Callable = _fn_start
    elif action == "stop" and entry.cloud == "podman":
        async def _fn_stop(
            profile: str = "default", epoch_pin: str = "",
            version: str = "lts", target: str = "",
            ctx: Context | None = None,
        ) -> str:
            def call(cfg, ep, **_):
                return getattr(provider, action)(profile_obj, cfg, ep,
                                                 version=version, target=target)
            return await _run(call, label, profile, epoch_pin, ctx=ctx,
                              version=version, target=target)
        _fn = _fn_stop
    else:
        async def _fn_lifecycle(
            profile: str = "default", epoch_pin: str = "",
            ctx: Context | None = None,
        ) -> str:
            def call(cfg, ep, **_):
                return getattr(provider, action)(profile_obj, cfg, ep)
            return await _run(call, label, profile, epoch_pin, ctx=ctx)
        _fn = _fn_lifecycle

    _fn.__name__ = label
    _version_target_doc = (
        " version selects a specific instance by version key (lts, latest, 2017, 2022, …) "
        "— acts on only that version; omit to use lts (back-compat). "
        "target overrides the Lima VM backend (lima-rosetta2-podman is the macOS default)."
    )
    _fn.__doc__ = (
        f"{action.title()} {entry.engine} on {entry.cloud}."
        + (_version_target_doc if entry.cloud == "podman" else "")
        + (" Pass ram_gb>0 to update this version's container memory cap before "
           "starting (0 = keep the limit set at setup time)."
           if action == "start" and entry.cloud == "podman" else "")
    )
    return _fn


def _capture(fn: Callable, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """Run a print-heavy sync function, capturing stdout/stderr into a report.

    Many CLI-facing helpers (audits, auth checks, provider provisioning) write
    progress to stdout and may raise SystemExit. MCP tools must return a string,
    so capture the output and surface it as {ok, exit_code, output, error}.
    """
    buf = io.StringIO()
    out: dict[str, Any] = {"ok": True, "exit_code": 0}
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            ret = fn(*args, **kwargs)
            if ret is not None and not isinstance(ret, (str, int, float, bool)):
                ret = None  # non-serializable return; rely on captured output
            out["result"] = ret
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if not exc.code else 1)
            out["exit_code"] = code
            out["ok"] = code == 0
        except Exception as exc:
            out["ok"] = False
            out["error"] = f"{type(exc).__name__}: {exc}"
    out["output"] = buf.getvalue()
    return out


# ── registration ─────────────────────────────────────────────────────────────

def register_tools(server: Any) -> None:
    """Register every (engine, cloud) tool plus the cross-cutting tools."""

    # ── Databases ────────────────────────────────────────────────────────────
    for entry in MATRIX:
        server.tool(name=f"setup_{entry.engine}_{entry.cloud}",
                    meta={"group": "databases"})(_bind_setup(entry))
        server.tool(name=f"teardown_{entry.engine}_{entry.cloud}",
                    meta={"group": "databases"})(_bind_teardown(entry))
        if entry.supports_stop_start:
            server.tool(name=f"stop_{entry.engine}_{entry.cloud}",
                        meta={"group": "databases"})(_bind_action(entry, "stop"))
            server.tool(name=f"start_{entry.engine}_{entry.cloud}",
                        meta={"group": "databases"})(_bind_action(entry, "start"))

    # ── Lakeflow ─────────────────────────────────────────────────────────────

    @server.tool(meta={"group": "lakeflow"})
    async def push_credentials(
        profile: str = "default", scope: str = "", name: str = "",
        target: str = "databricks", ctx: Context | None = None,
    ) -> str:
        """Push one locally-saved conn_blob to a cloud target if changed since last push."""
        if ctx is not None:
            await ctx.info(f"[push_credentials] pushing '{name}' -> {target}")
        cfg = load_settings(profile)
        resolved = scope or resolve_local_scope(cfg)
        await asyncio.to_thread(forge_push.push, cfg, resolved, name, target)
        result = {"pushed": name, "scope": resolved, "target": target}
        if ctx is not None:
            await ctx.info(f"[push_credentials] done - {result}")
        return json.dumps(result)

    @server.tool(meta={"group": "lakeflow"})
    async def push_all_credentials(
        profile: str = "default", scope: str = "",
        target: str = "databricks", ctx: Context | None = None,
    ) -> str:
        """Push all locally-saved conn_blobs in a scope that have changed."""
        if ctx is not None:
            await ctx.info(f"[push_all_credentials] pushing all -> {target}")
        cfg = load_settings(profile)
        resolved = scope or resolve_local_scope(cfg)
        pushed = await asyncio.to_thread(forge_push.push_all, cfg, resolved, target)
        result = {"pushed": pushed, "scope": resolved, "target": target,
                  "count": len(pushed)}
        if ctx is not None:
            await ctx.info(f"[push_all_credentials] done - pushed {len(pushed)} secret(s)")
        return json.dumps(result)

    @server.tool(meta={"group": "lakeflow"})
    async def remove_credentials(
        profile: str = "default", scope: str = "", name: str = "",
        delete_local: bool = False, ctx: Context | None = None,
    ) -> str:
        """Remove one secret from Databricks after teardown."""
        from forgedb.core.local_secrets import delete as _delete_local
        if ctx is not None:
            await ctx.info(f"[remove_credentials] removing '{name}' from Databricks")
        cfg = load_settings(profile)
        resolved = scope or resolve_local_scope(cfg)
        await asyncio.to_thread(forge_push.remove_from_databricks, cfg, resolved, name)
        deleted = _delete_local(resolved, name) if delete_local else False
        return json.dumps({"removed": name, "scope": resolved,
                           "target": "databricks", "local_deleted": deleted})

    @server.tool(meta={"group": "lakeflow"})
    async def remove_all_credentials(
        profile: str = "default", scope: str = "",
        delete_local: bool = False, ctx: Context | None = None,
    ) -> str:
        """Remove all pushed secrets in a scope from Databricks."""
        from forgedb.core.local_secrets import delete as _delete_local
        if ctx is not None:
            await ctx.info("[remove_all_credentials] removing all pushed secrets")
        cfg = load_settings(profile)
        resolved = scope or resolve_local_scope(cfg)
        removed = await asyncio.to_thread(
            forge_push.remove_all_from_databricks, cfg, resolved,
        )
        deleted_local: list[str] = []
        if delete_local:
            for n in removed:
                if _delete_local(resolved, n):
                    deleted_local.append(n)
        return json.dumps({"removed": removed, "scope": resolved,
                           "target": "databricks", "count": len(removed),
                           "local_deleted": deleted_local})

    # ── Local ───────────────────────────────────────────────────────────────

    def _load_local_env() -> Any:
        proj_root = pathlib.Path(__file__).resolve().parents[3]
        spec = importlib.util.spec_from_file_location(
            "setup_local_env", proj_root / "cli" / "setup_local_env.py",
        )
        mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod

    def _run_local(steps: dict[str, Any]) -> str:
        buf = io.StringIO()
        results: dict[str, bool] = {}
        with contextlib.redirect_stdout(buf):
            for lbl, fn in steps.items():
                try:
                    results[lbl] = bool(fn())
                except Exception as exc:
                    results[lbl] = False
                    print(f"  x  {lbl}: {exc}", flush=True)
        out = buf.getvalue()
        print(out, file=sys.stderr, end="", flush=True)
        return json.dumps({"ok": all(results.values()),
                           "steps": results, "output": out})

    @server.tool(meta={"group": "local"})
    async def setup_local_env(qemu: bool = True,
                              ctx: Context | None = None) -> str:
        """Bootstrap the forgedb-qemu Lima + Podman environment on Apple Silicon."""
        if ctx is not None:
            await ctx.info("[setup_local_env] bootstrapping Lima + Podman")
        m = _load_local_env()
        steps: dict[str, Any] = {}
        if qemu:
            steps["forgedb-qemu"] = lambda: m.step_lima_vm(m._QEMU_VM, "images-qemu")
        return await asyncio.to_thread(_run_local, steps)

    @server.tool(meta={"group": "local"})
    async def restart_local_env(qemu: bool = True,
                                ctx: Context | None = None) -> str:
        """Stop and restart the forgedb-qemu Lima VM."""
        if ctx is not None:
            await ctx.info("[restart_local_env] restarting Lima VMs")
        m = _load_local_env()
        steps: dict[str, Any] = {}
        if qemu:
            steps["forgedb-qemu restarted"] = lambda: m.step_restart_vm(
                m._QEMU_VM, "images-qemu",
            )
        return await asyncio.to_thread(_run_local, steps)

    @server.tool(meta={"group": "local"})
    async def save_images_local(qemu: bool = True,
                                ctx: Context | None = None) -> str:
        """Save Lima VM images to ~/forgedb-shared/image-tars/."""
        m = _load_local_env()
        steps: dict[str, Any] = {}
        if qemu:
            steps["qemu images saved"] = m.step_cache_images_qemu
        return await asyncio.to_thread(_run_local, steps)

    @server.tool(meta={"group": "local"})
    async def load_images_local(qemu: bool = True,
                                ctx: Context | None = None) -> str:
        """Load saved OCI archive tars into Lima VMs."""
        m = _load_local_env()
        steps: dict[str, Any] = {}
        if qemu:
            steps["qemu images loaded"] = m.step_load_images_qemu
        return await asyncio.to_thread(_run_local, steps)

    @server.tool(meta={"group": "local"})
    async def save_volumes_local(qemu: bool = True,
                                 ctx: Context | None = None) -> str:
        """Export named Podman volumes to ~/forgedb-shared/volume-tars/."""
        m = _load_local_env()
        steps: dict[str, Any] = {}
        if qemu:
            steps["qemu volumes saved"] = m.step_save_volumes_qemu
        return await asyncio.to_thread(_run_local, steps)

    @server.tool(meta={"group": "local"})
    async def load_volumes_local(qemu: bool = True,
                                 ctx: Context | None = None) -> str:
        """Import volume tars from ~/forgedb-shared/volume-tars/ into Lima VMs."""
        m = _load_local_env()
        steps: dict[str, Any] = {}
        if qemu:
            steps["qemu volumes loaded"] = m.step_load_volumes_qemu
        return await asyncio.to_thread(_run_local, steps)

    # ── Inspect ──────────────────────────────────────────────────────────────
    # Replaces the scripts_bash/ shell scripts with MCP-callable tools:
    #   create-all.sh          → setup_all_engines
    #   create-all.sh --prune  → nuke_local_containers + setup_all_engines
    #   sqlcli-all.sh          → list_running_containers + check_connections
    #   stop-start-all.sh      → stop_all_engines / start_all_engines

    @server.tool(meta={"group": "inspect"})
    async def list_running_containers(
        profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """List all running forgedb Podman containers with their engine, port, and blob path.

        Equivalent to: podman ps | grep <user-prefix>
        Also checks the forgedb-qemu Lima VM for additional containers.
        """
        import getpass
        import subprocess as sp
        from forgedb.cloudkit.identity import normalize_prefix
        from forgedb.core.paths import SECRETS_DIR

        prefix = normalize_prefix(getpass.getuser())
        containers: list[dict] = []

        from forgedb.container.runtime import podman_bin

        def _ps(extra_flags: list[str] = []) -> list[dict]:
            cmd = [podman_bin(), *extra_flags, "ps", "--format", "json"]
            try:
                r = sp.run(cmd, capture_output=True, text=True, timeout=10)
                if r.returncode != 0:
                    return []
                return json.loads(r.stdout) if r.stdout.strip() else []
            except Exception:
                return []

        # Canonical local targets — probe most-specific first so that when
        # the default podman command and an explicit Lima connection both route
        # to the same VM (common on macOS), containers are recorded under the
        # correct target label and the duplicate native entry is dropped.
        seen_names: set[str] = set()
        for flags, target in (
            (["--connection", CONNECTION_LIMA_ROSETTA2_PODMAN], "lima-rosetta2-podman"),
            (["--connection", CONNECTION_LIMA_QEMU_PODMAN], "lima-qemu-podman"),
            ([], "native-podman"),
        ):
            for c in _ps(flags):
                names = c.get("Names") or []
                if isinstance(names, str):
                    names = [names]
                for name in names:
                    if not name.startswith(prefix):
                        continue
                    if name in seen_names:
                        continue  # already recorded under a more specific target
                    seen_names.add(name)
                    # Podman `ps --format json` uses snake_case "host_port";
                    # Docker uses "PublicPort". Support both so the published
                    # host port is reported regardless of runtime.
                    ports = c.get("Ports", []) or []
                    pub_ports = [
                        p.get("host_port") or p.get("PublicPort")
                        for p in ports
                        if isinstance(p, dict) and (p.get("host_port") or p.get("PublicPort"))
                    ]
                    # Find matching conn_blob in secrets dir. The secret is keyed
                    # by instance_id, which differs from the podman_container name
                    # (e.g. "...mssql-local..." vs "...mssql-2022--host-local..."),
                    # so try the exact filename first, then scan for a blob whose
                    # podman_container / instance_id matches this container name.
                    blob_path: str = ""
                    engine_guess: str = ""
                    scope_dirs = sorted(SECRETS_DIR.iterdir()) if SECRETS_DIR.exists() else []
                    for scope_dir in scope_dirs:
                        f = scope_dir / f"{name}.json"
                        if f.exists():
                            blob_path = str(f)
                            try:
                                engine_guess = (json.loads(f.read_text()).get("db_type")
                                                or json.loads(f.read_text()).get("engine", ""))
                            except Exception:
                                pass
                            break
                    if not blob_path:
                        for scope_dir in scope_dirs:
                            for f in scope_dir.glob("*.json"):
                                if f.name.endswith(".meta.json"):
                                    continue
                                try:
                                    b = json.loads(f.read_text())
                                except Exception:
                                    continue
                                if not isinstance(b, dict):
                                    continue
                                if name in (b.get("podman_container"), b.get("instance_id")):
                                    blob_path = str(f)
                                    engine_guess = b.get("db_type") or b.get("engine", "")
                                    break
                            if blob_path:
                                break
                    containers.append({
                        "name": name,
                        "engine": engine_guess,
                        "ports": pub_ports,
                        "target": target,
                        "blob": blob_path,
                        "status": c.get("State", "running"),
                    })

        if ctx is not None:
            await ctx.info(f"[list_running_containers] found {len(containers)} container(s)")
        return json.dumps({"containers": containers, "prefix": prefix, "count": len(containers)},
                          indent=2)

    @server.tool(meta={"group": "inspect"})
    async def host_resources(ctx: Context | None = None) -> str:
        """Report Lima VM total/free RAM and per-container memory caps (read-only).

        Reads /proc/meminfo from the forgedb-lima-rosetta2-podman Lima VM and
        inspects each running container's HostConfig.Memory via the Podman API.

        Use this before adjusting ram_gb to know the available headroom:
          - vm.total_gb   — how much RAM the Lima VM itself has
          - vm.available_gb — RAM not yet committed (free + reclaimable)
          - containers[*].memory_cap_gb — current per-container limit (null = unlimited)

        The Lima VM tops out around 24 GB; raising a container cap beyond
        vm.available_gb + existing caps risks OOM-killing other containers.
        """
        import getpass
        import shutil
        import subprocess as sp
        from forgedb.cloudkit.identity import normalize_prefix
        from forgedb.container.client import client as _docker_client

        result: dict[str, Any] = {"vm": {}, "containers": []}

        # Lima VM memory via /proc/meminfo
        limactl = shutil.which("limactl") or "/opt/homebrew/bin/limactl"
        vm_name = CONNECTION_LIMA_ROSETTA2_PODMAN
        try:
            r = await asyncio.to_thread(
                sp.run,
                [limactl, "shell", vm_name, "cat", "/proc/meminfo"],
                capture_output=True, text=True, timeout=15,
            )
            if r.returncode == 0:
                meminfo: dict[str, int] = {}
                for line in r.stdout.splitlines():
                    if ":" in line:
                        key, _, val = line.partition(":")
                        parts = val.strip().split()
                        if parts:
                            # Values are in kB; convert to bytes
                            meminfo[key.strip()] = int(parts[0]) * 1024
                total = meminfo.get("MemTotal", 0)
                avail = meminfo.get("MemAvailable", 0)
                result["vm"] = {
                    "name": vm_name,
                    "total_gb": round(total / (1024 ** 3), 1),
                    "available_gb": round(avail / (1024 ** 3), 1),
                    "used_gb": round((total - avail) / (1024 ** 3), 1),
                }
        except Exception as exc:
            result["vm"] = {"error": str(exc)}

        # Per-container memory caps — check rosetta2 VM then fall back to default
        prefix = normalize_prefix(getpass.getuser())
        seen_ctrs: set[str] = set()
        for conn in (CONNECTION_LIMA_ROSETTA2_PODMAN, None):
            try:
                ctrs = await asyncio.to_thread(_docker_client(conn).containers.list)
                for c in ctrs:
                    if not c.name or not c.name.startswith(prefix):
                        continue
                    if c.name in seen_ctrs:
                        continue
                    seen_ctrs.add(c.name)
                    cap = c.attrs.get("HostConfig", {}).get("Memory", 0) or 0
                    result["containers"].append({
                        "name": c.name,
                        "status": c.status,
                        "memory_cap_bytes": cap,
                        "memory_cap_gb": round(cap / (1024 ** 3), 2) if cap else None,
                    })
            except Exception:
                pass

        result["container_count"] = len(result["containers"])
        if ctx is not None:
            await ctx.info(
                f"[host_resources] vm={result['vm']} "
                f"containers={result['container_count']}"
            )
        return json.dumps(result, indent=2)

    @server.tool(meta={"group": "inspect"})
    async def host_capability(
        connection: str,
        ctx: Context | None = None,
    ) -> str:
        """Return the widest deployment capability slug for a Podman host.

        Unlike host_deployment (native tier for multi-arch engines), this always
        returns the fullest tier: the rosetta2 Lima host reports linux_amd64_rosetta_lima.

        connection  Podman connection name or local backend target
                    (e.g. "forgedb-lima-rosetta2-podman", "fancystreet").

        Returns JSON: {"capability": "<slug>"} e.g. {"capability": "linux_amd64_rosetta_lima"}.
        """
        from forgedb.container.introspect import capability_slug as _capability_slug

        slug = await asyncio.to_thread(_capability_slug, connection)
        if ctx is not None:
            await ctx.info(f"[host_capability] connection={connection!r} -> {slug!r}")
        return json.dumps({"capability": slug})

    @server.tool(meta={"group": "inspect"})
    async def host_deployment(
        connection: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Return the native deployment slug for a Podman host or local target.

        connection  Podman connection name (e.g. "forgedb-lima-rosetta2-podman",
                    "fancystreet") or backend target string (e.g. "lima-rosetta2-podman").
                    Empty -> the active local backend.

        Returns JSON: {"deployment": "<slug>"} e.g. {"deployment": "linux_amd64"}.
        """
        from forgedb.container.introspect import deployment_slug as _deployment_slug

        slug = await asyncio.to_thread(_deployment_slug, connection)
        if ctx is not None:
            await ctx.info(f"[host_deployment] connection={connection!r} -> {slug!r}")
        return json.dumps({"deployment": slug})

    @server.tool(meta={"group": "inspect"})
    async def host_ram(
        connection: str,
        ctx: Context | None = None,
    ) -> str:
        """Return total host RAM in GiB via the Podman socket.

        connection  Podman connection name (e.g. "fancystreet",
                    "forgedb-lima-rosetta2-podman").

        Returns JSON: {"connection": "<name>", "total_ram_gb": <int>}.
        Raises on connection failure.
        """
        from forgedb.container.introspect import host_ram_gb as _host_ram_gb

        gb = await asyncio.to_thread(_host_ram_gb, connection)
        result = {"connection": connection, "total_ram_gb": gb}
        if ctx is not None:
            await ctx.info(f"[host_ram] connection={connection!r} → {gb}g")
        return json.dumps(result)

    @server.tool(meta={"group": "inspect"})
    async def host_min_ram(
        db_type: str,
        ctx: Context | None = None,
    ) -> str:
        """Return the per-engine local_min_ram_gb floor from engines.yaml.

        db_type  engine type (e.g. "db2", "mysql", "postgresql").

        Returns JSON: {"db_type": "<type>", "min_ram_gb": <int>}.
        """
        from forgedb.container.introspect import host_min_ram_gb as _host_min_ram_gb

        gb = await asyncio.to_thread(_host_min_ram_gb, db_type)
        result = {"db_type": db_type, "min_ram_gb": gb}
        if ctx is not None:
            await ctx.info(f"[host_min_ram] db_type={db_type!r} → {gb}g")
        return json.dumps(result)

    @server.tool(meta={"group": "inspect"})
    async def check_connections(
        profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Test connectivity to every running forgedb Podman container.

        Equivalent to sqlcli-all.sh: iterates running containers and probes both
        the DBA and the LFC user with can_connect() for each (mirrors
        `forgedb connect <name> --ping 1 [--dba]`). A container is "ok" only when
        every probed identity connects. Returns a per-identity report.
        """
        import importlib

        # Reuse list_running_containers inline to avoid a live MCP call
        raw = json.loads(
            await list_running_containers(profile=profile, ctx=None)
        )
        results: list[dict] = []
        for c in raw["containers"]:
            name = c["name"]
            blob_path = c["blob"]
            result: dict = {"name": name, "engine": c["engine"], "ok": False, "error": ""}
            if not blob_path:
                result["error"] = "no conn_blob found in secrets dir"
                results.append(result)
                continue
            try:
                # Read through local_secrets so passwords stored in the
                # credentials backend are re-injected — the on-disk blob JSON has
                # them stripped, so a raw json.load() would probe with empty
                # passwords and always fail.
                from forgedb.core import local_secrets as lsec
                bp = pathlib.Path(blob_path)
                blob = lsec.read(bp.parent.name, bp.stem)
                if not isinstance(blob, dict):
                    blob = json.loads(bp.read_text())
                db_type: str = blob.get("db_type") or blob.get("engine") or ""
                if not db_type:
                    result["error"] = "db_type missing from blob"
                    results.append(result)
                    continue
                # Map db_type to engine module name (e.g. "postgresql" → "postgres")
                _TYPE_MAP = {
                    "postgresql": "postgres", "sqlserver": "sqlserver",
                    "mysql": "mysql", "mariadb": "mariadb",
                    "oracle": "oracle", "mongodb": "mongodb",
                    "db2": "db2", "informix": "informix",
                    "spark": "spark", "spark_uc": "spark_uc",
                }
                engine_mod = _TYPE_MAP.get(db_type, db_type)
                can_connect = importlib.import_module(
                    f"forgedb.engines.{engine_mod}.configure",
                ).can_connect
                host = blob.get("host_fqdn") or blob.get("host", "127.0.0.1")
                port = blob.get("port", 0)
                _OPT_KEYS = {"sslmode", "trust", "auth_db"}
                base_kwargs = {k: blob[k] for k in _OPT_KEYS if k in blob}
                default_catalog = blob.get("catalog") or ""
                # Identities to probe, mirroring `forgedb connect --ping 1 [--dba]`:
                #   dba       → blob["dba"] sub-dict (admin login)
                #   lfc_user  → top-level user/password (v2 LFC user creds)
                dba = blob.get("dba") or {}
                identities = [
                    ("dba", dba.get("user", ""), dba.get("password", ""),
                     dba.get("catalog") or default_catalog),
                    ("lfc_user", blob.get("user", ""), blob.get("password", ""),
                     default_catalog),
                ]
                probes: list[dict] = []
                for label, user, password, catalog in identities:
                    if not user:
                        continue  # identity not present in this blob
                    kwargs = dict(base_kwargs)
                    if catalog:
                        kwargs["catalog"] = catalog
                    probe: dict = {"identity": label, "ok": False, "error": ""}
                    try:
                        ok = await asyncio.to_thread(
                            can_connect, host, port, user, password, **kwargs)
                        probe["ok"] = bool(ok)
                    except Exception as exc:
                        probe["error"] = str(exc)
                    probes.append(probe)
                result["identities"] = probes
                result["ok"] = bool(probes) and all(p["ok"] for p in probes)
                result["host"] = f"{host}:{port}"
            except Exception as exc:
                result["error"] = str(exc)
            results.append(result)
            if ctx is not None:
                icon = "✓" if result["ok"] else "✗"
                detail = " ".join(
                    f"{p['identity']}={'ok' if p['ok'] else 'FAIL'}"
                    for p in result.get("identities", [])
                ) or result["error"]
                await ctx.info(f"  {icon} {name}: {result.get('host', '')} {detail}")

        passed = sum(1 for r in results if r["ok"])
        failed = len(results) - passed
        summary = f"{passed}/{len(results)} connections OK"
        if ctx is not None:
            await ctx.info(f"[check_connections] {summary}")
        return json.dumps({"summary": summary, "passed": passed, "failed": failed,
                           "results": results}, indent=2)

    # ── Instance ─────────────────────────────────────────────────────────────

    @server.tool(meta={"group": "instance"})
    async def nuke_local_containers(
        volumes: bool = True,
        confirm: bool = False,
        ctx: Context | None = None,
    ) -> str:
        """Force-remove ALL Podman containers and optionally all volumes.

        Equivalent to: podman rm -a -f [&& podman volume rm -a -f]
        DESTRUCTIVE — requires confirm=True. Runs on the canonical local targets.
        """
        import subprocess as sp

        from forgedb.container.runtime import podman_bin

        if not confirm:
            return json.dumps({
                "ok": False,
                "error": "Pass confirm=True to destroy all containers and volumes.",
            })

        steps: list[dict] = []

        def _run_nuke(flags: list[str], target: str) -> None:
            for subcmd in (["rm", "-a", "-f"],
                           *([ ["volume", "rm", "-a", "-f"] ] if volumes else [])):
                cmd = [podman_bin(), *flags, *subcmd]
                r = sp.run(cmd, capture_output=True, text=True, timeout=30)
                steps.append({
                    "target": target, "cmd": " ".join(subcmd),
                    "ok": r.returncode == 0,
                    "output": (r.stdout or r.stderr or "").strip()[:200],
                })

        _run_nuke([], "native-podman")
        for vm in (CONNECTION_LIMA_QEMU_PODMAN, CONNECTION_LIMA_ROSETTA2_PODMAN):
            _run_nuke(["--connection", vm], vm)

        ok = all(s["ok"] for s in steps)
        if ctx is not None:
            await ctx.info(f"[nuke_local_containers] {'done' if ok else 'errors'} "
                           f"— {len(steps)} steps")
        return json.dumps({"ok": ok, "steps": steps}, indent=2)

    @server.tool(meta={"group": "databases"})
    async def setup_all_engines(
        profile: str = "default",
        target: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Provision every Podman engine in MATRIX in sequence.

        Equivalent to create-all.sh. Pass target='lima-rosetta2-podman' (macOS default),
        'lima-qemu-podman' (QEMU), or 'native-podman' (Linux); omit to use platform default.
        """
        podman_entries = [e for e in MATRIX if e.cloud == "podman"]
        results: list[dict] = []
        for entry in podman_entries:
            label = f"{entry.engine}/podman"
            provider = importlib.import_module(entry.provider_module)
            profile_obj = get_profile(entry.engine)
            try:
                kwargs: dict[str, Any] = {}
                if target:
                    kwargs["target"] = target
                def call(cfg, epoch_pin, **kw):
                    return provider.setup(profile_obj, cfg, epoch_pin, **kw)
                if ctx is not None:
                    await ctx.info(f"[setup_all_engines] starting {label}")
                cfg = load_settings(profile)
                res = await asyncio.to_thread(call, cfg, "", **kwargs)
                results.append({"engine": entry.engine, "ok": True, "result": str(res)[:200]})
            except Exception as exc:
                results.append({"engine": entry.engine, "ok": False, "error": str(exc)})
                if ctx is not None:
                    await ctx.error(f"[setup_all_engines] {label} FAILED: {exc}")
        passed = sum(1 for r in results if r["ok"])
        return json.dumps({"passed": passed, "total": len(results), "results": results}, indent=2)

    @server.tool(meta={"group": "databases"})
    async def stop_all_engines(
        profile: str = "default",
        keep: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Stop every Podman engine that supports stop/start.

        Equivalent to: stop-start-all.sh stop

        Pass keep as a space- or comma-separated list of engine names (or
        engine:version pairs) to leave those engines running. The engine name
        is matched; version qualifiers are accepted for readability but engine-
        level granularity is applied (use stop_<engine>_podman(version=…) for
        per-version control within one engine).

        Examples:
          keep="sqlserver"           — stops everything except all SQL Server containers
          keep="sqlserver mysql"     — stops everything except SQL Server and MySQL
          keep="sqlserver:2022"      — stops everything except SQL Server (version label
                                       noted but whole engine is kept; use
                                       stop_sqlserver_podman(version="2017") etc.
                                       to stop individual versions afterwards)
        """
        return await _bulk_action("stop", profile, ctx, keep=keep)

    @server.tool(meta={"group": "databases"})
    async def start_all_engines(
        profile: str = "default",
        ram_gb: int = 0,
        ctx: Context | None = None,
    ) -> str:
        """Start every Podman engine that supports stop/start.

        Equivalent to: stop-start-all.sh start

        Pass ram_gb>0 to update each container's memory cap before starting
        (0 = keep whatever limit was set at setup time).
        """
        return await _bulk_action("start", profile, ctx, ram_gb=ram_gb)

    async def _bulk_action(action: str, profile: str, ctx: Context | None,
                           ram_gb: int = 0, keep: str = "") -> str:
        # Parse keep list: "sqlserver mysql:lts" → {"sqlserver", "mysql"}
        # Version qualifier is noted but engine-level filtering is applied.
        _keep_engines: set[str] = set()
        for tok in keep.replace(",", " ").split():
            eng = tok.split(":")[0].strip()
            if eng:
                _keep_engines.add(eng)

        podman_entries = [e for e in MATRIX if e.cloud == "podman" and e.supports_stop_start]
        results: list[dict] = []
        for entry in podman_entries:
            if _keep_engines and entry.engine in _keep_engines:
                results.append({"engine": entry.engine, "ok": True, "kept": True})
                if ctx is not None:
                    await ctx.info(f"[{action}_all_engines] skipping {entry.engine} (kept)")
                continue

            label = f"{action}_{entry.engine}_podman"
            provider = importlib.import_module(entry.provider_module)
            profile_obj = get_profile(entry.engine)
            try:
                if ctx is not None:
                    await ctx.info(f"[{action}_all_engines] {label}")
                cfg = load_settings(profile)
                if action == "start" and ram_gb > 0:
                    await asyncio.to_thread(provider.start, profile_obj, cfg, "",
                                            ram_gb=ram_gb)
                else:
                    await asyncio.to_thread(getattr(provider, action), profile_obj, cfg, "")
                results.append({"engine": entry.engine, "ok": True})
            except Exception as exc:
                results.append({"engine": entry.engine, "ok": False, "error": str(exc)})
        passed = sum(1 for r in results if r["ok"])
        return json.dumps({"action": action, "passed": passed,
                           "total": len(results), "results": results}, indent=2)

    # ── Config ───────────────────────────────────────────────────────────────

    @server.tool(meta={"group": "config"})
    async def credentials_status(
        ctx: Context | None = None,
    ) -> str:
        """Return the active password-storage backend and keyring availability.

        Passwords are separated from the on-disk conn_blob JSON files.
        Default backend is plaintext-file (~/.forgedb2/credentials/).
        Set FORGEDB_USE_KEYRING=1 to opt into the OS keychain instead.
        """
        from forgedb.core.credentials import get_credentials_service, is_keyring_usable

        svc = get_credentials_service()
        keyring_ok = is_keyring_usable()
        info: dict[str, Any] = {
            "backend": svc.backend_name,
            "keyring_usable": keyring_ok,
        }
        if svc.backend_name == "keyring":
            try:
                import keyring  # type: ignore[import]
                be = keyring.get_keyring()
                info["keyring_implementation"] = f"{type(be).__name__} ({be.__module__})"
            except Exception:
                pass
        elif "ephemeral" in svc.backend_name:
            info["warning"] = (
                "Passwords are NOT persisted between sessions. "
                "Switch to the default plaintext-file backend or set FORGEDB_USE_KEYRING=1 "
                "for the OS keychain."
            )
        return json.dumps(info, indent=2)

    @server.tool(meta={"group": "instance"})
    async def reconfigure(
        server_name: str,
        scope: str = "forgedb",
        profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Re-run configure() against an existing cloud instance using stored credentials.

        Reads the conn blob for server_name and calls profile.configure() — the
        same function used during initial create.  Creates any missing users, catalogs,
        schema objects, and sample data without touching objects that already exist.

        Safe to run at any time.  Exercises the same verification helpers used by
        recover and rotate, so problems are caught early.

        Examples: reconfigure(server_name="my-instance-1234")
        """
        from forgedb.clouds.reconfigure import reconfigure_server

        cfg = load_settings(profile)
        if ctx is not None:
            await ctx.info(f"[reconfigure] starting — server={server_name!r}")
            await ctx.report_progress(0, 1)
        try:
            updated = await asyncio.to_thread(
                reconfigure_server, server_name, cfg, scope=scope
            )
            if ctx is not None:
                await ctx.report_progress(1, 1)
            return json.dumps({"ok": True, "server_name": server_name,
                               "db_type": (updated or {}).get("db_type", "")}, indent=2)
        except SystemExit as exc:
            return json.dumps({"ok": False, "error": str(exc)}, indent=2)
        except Exception as exc:
            if ctx is not None:
                await ctx.info(f"[reconfigure] error: {exc}")
            raise

    @server.tool(meta={"group": "instance"})
    async def recreate(
        server_name: str,
        scope: str = "forgedb",
        epoch_pin: str = "",
        profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Re-provision a lost cloud resource, preserving original credentials.

        The local conn blob must still exist (the cloud resource is gone but local
        secrets are present).  All passwords — DBA and LFC users — are taken from
        the local secrets store, so the new instance is configured identically to
        the original.

        epoch_pin: override epoch (derived from server_name when omitted).

        Examples: recreate(server_name="my-instance-1234")
        """
        from forgedb.clouds.recreate import recreate_server

        cfg = load_settings(profile)
        if ctx is not None:
            await ctx.info(f"[recreate] starting — server={server_name!r} epoch={epoch_pin or '(auto)'}")
            await ctx.report_progress(0, 1)
        try:
            updated = await asyncio.to_thread(
                recreate_server, server_name, cfg, scope=scope, epoch_pin=epoch_pin
            )
            if ctx is not None:
                await ctx.report_progress(1, 1)
            return json.dumps({"ok": True, "server_name": server_name,
                               "db_type": (updated or {}).get("db_type", "")}, indent=2)
        except SystemExit as exc:
            return json.dumps({"ok": False, "error": str(exc)}, indent=2)
        except Exception as exc:
            if ctx is not None:
                await ctx.info(f"[recreate] error: {exc}")
            raise

    # ── Config (continued) ───────────────────────────────────────────────────

    @server.tool(meta={"group": "config"})
    async def config_show(
        profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Show the current effective forgedb configuration for the named cloudkit profile.

        Includes user_prefix, shared_group_prefix, scenario, local config scope,
        and Databricks scope so you can confirm which shared infrastructure prefix
        and personal prefix are active before running setup/teardown.

        To change values use config_set.
        """
        import getpass
        from forgedb.cloudkit.identity import normalize_prefix as _np
        from forgedb.cloudkit.settings import _CLOUDKIT_DIR

        cfg = load_settings(profile)
        profile_path = _CLOUDKIT_DIR / f"{profile}.json"

        user_prefix_raw = getattr(cfg.app, "user_prefix", "") or ""
        effective_user_prefix = user_prefix_raw or _np(getpass.getuser())

        subnet_ids = list(getattr(cfg.aws, "subnet_ids", []) or [])
        result: dict[str, Any] = {
            "profile": profile,
            "profile_path": str(profile_path),
            "profile_exists": profile_path.exists(),
            "app": {
                "user_prefix": user_prefix_raw or "(auto)",
                "effective_user_prefix": effective_user_prefix,
                "shared_group_prefix": getattr(cfg.app, "shared_group_prefix", "") or "forgedb",
                "scenario": getattr(cfg.app, "scenario", "") or "",
                "config_secret_scope": resolve_local_scope(cfg),
            },
            "aws": {
                "subnet_ids": subnet_ids,
                "subnet_group_autocreate": bool(subnet_ids),
                "note": (
                    "subnet_ids configured — shared DB subnet group will be auto-created"
                    if subnet_ids else
                    "subnet_ids not set — uses AWS 'default' subnet group (custom VPCs need this)"
                ),
            },
            "databricks": {
                "secret_scope": resolve_databricks_scope(cfg),
            },
        }

        # Show what shared resource names will look like with the current prefix
        from forgedb.core.names import CONVENTION as _C
        shared = _C.shared_names(result["app"]["shared_group_prefix"])
        result["shared_resource_names"] = {
            "azure_vnet": shared.vnet,
            "azure_vm_subnet": shared.vm_subnet,
            "azure_mi_subnet": shared.mi_subnet,
            "aws_lfc_sg_prefix": f"{shared.aws_lfc_sg}-vpc-<vpc_suffix>",
            "aws_user_sg_prefix": f"{shared.aws_user_sg}-vpc-<vpc_suffix>",
            "aws_subnet_group_prefix": f"{shared.aws_subnet_grp}-<vpc_id>",
            "aws_param_grp_prefix": shared.aws_param_grp,
            "gcp_fw_developer": shared.gcp_fw_developer,
        }

        return json.dumps(result, indent=2)

    @server.tool(meta={"group": "config"})
    async def config_set(
        profile: str = "default",
        user_prefix: str = "",
        shared_group_prefix: str = "",
        scenario: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Update forgedb settings in the cloudkit profile file.

        Writes changes to ~/.cloudkit/<profile>.json under the 'app' block.
        Only fields you explicitly pass are changed; others are left as-is.

        user_prefix: your personal name prefix used in all DB/VM/container names
            (e.g. "alice" → "alice-mysql-eastus-..."). Leave blank to let forgedb
            auto-detect from your OS user or cloud identity.

        shared_group_prefix: prefix for shared cloud infrastructure — VNets,
            subnets, security groups, DB subnet groups, parameter groups, firewall
            rules. Default "forgedb" shares with all users. Set to a personal value
            (e.g. "alice-test") for isolated infra testing.
            See docs/cloud-resource-limits.md for details.

        scenario: appended to user_prefix for multi-tenancy
            (e.g. scenario "perf" → prefix "alice-perf-...").
        """
        from forgedb.cloudkit.settings import _CLOUDKIT_DIR

        profile_path = _CLOUDKIT_DIR / f"{profile}.json"
        profile_path.parent.mkdir(parents=True, exist_ok=True)

        # Load existing content (if any)
        existing: dict[str, Any] = {}
        if profile_path.exists():
            import json as _json
            try:
                existing = _json.loads(profile_path.read_text())
            except Exception:
                pass

        # Deep-merge changes into app block
        app_block = existing.setdefault("app", {})
        changed: dict[str, Any] = {}
        if user_prefix:
            app_block["user_prefix"] = user_prefix
            changed["user_prefix"] = user_prefix
        if shared_group_prefix:
            app_block["shared_group_prefix"] = shared_group_prefix
            changed["shared_group_prefix"] = shared_group_prefix
        if scenario:
            app_block["scenario"] = scenario
            changed["scenario"] = scenario

        if not changed:
            return json.dumps({
                "message": "No changes requested — pass user_prefix, shared_group_prefix, or scenario.",
                "profile": profile,
                "profile_path": str(profile_path),
            }, indent=2)

        profile_path.write_text(json.dumps(existing, indent=2))
        if ctx is not None:
            await ctx.info(f"[config_set] wrote {changed} to {profile_path}")

        return json.dumps({
            "message": f"Updated {list(changed.keys())} in {profile_path}",
            "profile": profile,
            "changed": changed,
        }, indent=2)

    # ── Local ───────────────────────────────────────────────────────────────

    @server.tool(meta={"group": "local"})
    async def preview_db_name(
        service: str, target: str = "", epoch_pin: str = "",
        scope: str = "", version: str = "lts", profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Preview the exact resource names a setup call will use.

        Names are deterministic from (user_prefix, service, location, epoch) and
        the epoch is STABLE per scope:
          * omit epoch_pin → reuses the persisted epoch → SAME names every time
            (re-running setup is idempotent — same container/instance);
          * pass epoch_pin → mints NEW names / a new instance;
          * if no epoch is persisted yet and none is pinned, setup will allocate a
            fresh time-based epoch at provision time (shown here as epoch 0).

        This mirrors the real provisioning resolution
        (state.epoch(epoch_pin or cfg.app.instance_key)) and never writes state.
        """
        from forgedb.core.state import State

        cfg = load_settings(profile)
        rscope = scope or resolve_local_scope(cfg)
        st = State(cfg, rscope)
        pfx = CONVENTION.pfx(st.user_prefix, getattr(cfg.app, "scenario", "") or "")
        location = target or "local"

        pinned = epoch_pin or getattr(cfg.app, "instance_key", "") or ""
        persisted = st.get("infra/epoch")
        if pinned:
            epoch = int(pinned)
            source = "pinned"
            reused = bool(persisted) and pinned == persisted
        elif persisted:
            epoch = int(persisted)
            source = "reused-persisted"
            reused = True
        else:
            epoch = 0
            source = "none-yet"
            reused = False

        result: dict[str, Any] = {
            "prefix": pfx, "service": service, "target": target or "(auto)",
            "epoch": epoch, "epoch_source": source, "epoch_reused": reused,
            "epoch_pin_arg": epoch_pin,
        }
        if epoch:
            n = CONVENTION.db_names(pfx, service, location, epoch)
            result["names"] = {
                "server": n.server, "db": n.db, "pe_name": n.pe_name,
                "lsec_key": n.server, "arm": n.arm,
            }
            result["note"] = (
                "Pinned epoch — these are the names this epoch_pin will use; pass "
                "the same epoch_pin again to reuse them."
                if source == "pinned" and not reused else
                "Re-running setup without epoch_pin reuses this epoch and these "
                "names. Pass epoch_pin for a new instance."
            )
        else:
            result["names"] = None
            result["note"] = (
                "No epoch persisted for this scope yet — setup will allocate a "
                "fresh time-based epoch. Pass epoch_pin to choose names now."
            )
        return json.dumps(result, indent=2)

    # ── Diagnostics (read-only) ───────────────────────────────────────────────

    def _resolve_scope(scope: str, profile: str) -> str:
        return scope or resolve_local_scope(load_settings(profile))

    @server.tool(meta={"group": "inspect"})
    async def audit_database(
        server: str, scope: str = "", profile: str = "default",
        idle_hours: int = 1, long_secs: int = 60, trust: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Security audit for a PostgreSQL instance from its local secret (CLI: audit).

        Connects as the DBA and reports suspicious connections, privilege misuse,
        stale credentials, and replication slot lag. trust is a space/comma list
        of trusted IP prefixes to exclude from the external-IP check.
        """
        from forgedb.core import local_secrets as lsec
        from forgedb.dbkit.audit import run_audit_from_secret

        rscope = _resolve_scope(scope, profile)
        secret = lsec.read(rscope, server)
        if not isinstance(secret, dict):
            return json.dumps({"ok": False, "error": f"secret '{server}' not found in '{rscope}'"})
        cidrs = [c for c in trust.replace(",", " ").split() if c] or None
        out = await asyncio.to_thread(
            _capture, run_audit_from_secret, secret,
            idle_threshold_hours=idle_hours,
            long_query_threshold_secs=long_secs, trusted_cidrs=cidrs)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "inspect"})
    async def replication_status(
        server: str, scope: str = "", profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Replication report for a DB from its local secret (CLI: replication).

        SQL Server: CDC/CT lag. PostgreSQL: replication slot / WAL sender health.
        Connects as the DBA user.
        """
        from forgedb.core import local_secrets as lsec
        from forgedb.dbkit.repl import run_repl_from_secret

        rscope = _resolve_scope(scope, profile)
        secret = lsec.read(rscope, server)
        if not isinstance(secret, dict):
            return json.dumps({"ok": False, "error": f"secret '{server}' not found in '{rscope}'"})
        out = await asyncio.to_thread(_capture, run_repl_from_secret, secret)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "inspect"})
    async def cloud_quota(
        cloud: str = "all", profile: str = "default", ctx: Context | None = None,
    ) -> str:
        """Check cloud shared-resource quotas (CLI: quota). cloud: azure|aws|gcp|all."""
        import os
        from forgedb.clouds.quota import run_audit

        if profile and profile != "default":
            os.environ["CLOUDKIT_PROFILE"] = profile
        out = await asyncio.to_thread(_capture, run_audit, cloud=cloud)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "config"})
    async def check_auth(profile: str = "default", ctx: Context | None = None) -> str:
        """Verify cloud auth across Azure, AWS, GCP, Databricks (CLI: whoami / setup auth)."""
        from forgedb.cloudkit.whoami import main as _whoami

        out = await asyncio.to_thread(_capture, _whoami)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "config"})
    async def system_check(ctx: Context | None = None) -> str:
        """Read-only status: container runtime, cloud CLIs, DB clients, auth (CLI: setup check)."""
        from forgedb.system import run_check

        out = await asyncio.to_thread(_capture, run_check)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "config"})
    async def setup_aliases(ctx: Context | None = None) -> str:
        """Print recommended shell aliases for the dual Lima VM setup (CLI: setup aliases)."""
        from forgedb.system import step_aliases

        out = await asyncio.to_thread(_capture, step_aliases)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "inspect"})
    async def ping_connection(
        server: str, identity: str = "lfc_user", scope: str = "",
        profile: str = "default", ctx: Context | None = None,
    ) -> str:
        """Connectivity check for ONE instance + identity (CLI: connect <name> --ping 1 [--dba]).

        identity: 'dba' for the admin login, otherwise a key from the blob's
        users dict (lfc_user, lfc_user_public, lfc_user_png).
        """
        import importlib as _il
        from forgedb.core import local_secrets as lsec

        rscope = _resolve_scope(scope, profile)
        blob = lsec.read(rscope, server)
        if not isinstance(blob, dict):
            return json.dumps({"ok": False, "error": f"secret '{server}' not found in '{rscope}'"})
        db_type = blob.get("db_type") or blob.get("engine") or ""
        _TYPE_MAP = {"postgresql": "postgres"}
        can_connect = _il.import_module(
            f"forgedb.engines.{_TYPE_MAP.get(db_type, db_type)}.configure").can_connect
        host = blob.get("host_fqdn") or blob.get("host", "127.0.0.1")
        port = blob.get("port", 0)
        kwargs = {k: blob[k] for k in ("sslmode", "trust", "auth_db") if k in blob}
        if identity == "dba":
            dba = blob.get("dba") or {}
            user, password = dba.get("user", ""), dba.get("password", "")
            catalog = dba.get("catalog") or blob.get("catalog") or ""
        elif identity in ("lfc_user", ""):
            user, password = blob.get("user", ""), blob.get("password", "")
            catalog = blob.get("catalog") or ""
        else:
            u = (blob.get("users") or {}).get(identity) or {}
            user, password = u.get("user", identity), u.get("password", "")
            catalog = u.get("catalog") or blob.get("catalog") or ""
        if catalog:
            kwargs["catalog"] = catalog
        result: dict = {"server": server, "identity": identity,
                        "user": user, "host": f"{host}:{port}", "ok": False, "error": ""}
        if not user or not password:
            result["error"] = f"identity '{identity}' has no stored credentials"
            return json.dumps(result, indent=2)
        try:
            ok = await asyncio.to_thread(can_connect, host, port, user, password, **kwargs)
            result["ok"] = bool(ok)
        except Exception as exc:
            result["error"] = str(exc)
        return json.dumps(result, indent=2)

    # ── Instance operations ───────────────────────────────────────────────────

    @server.tool(meta={"group": "instance"})
    async def remove_instance(
        name: str, delete_secret: bool = True, scope: str = "",
        profile: str = "default", ctx: Context | None = None,
    ) -> str:
        """Remove ONE resource by name — cloud DB, local/remote Podman, or VM (CLI: rm)."""
        from forgedb.core.rm import remove_resource

        cfg = load_settings(profile)
        rscope = scope or resolve_local_scope(cfg)
        out = await asyncio.to_thread(
            _capture, remove_resource, name, cfg,
            scope=rscope, delete_secret=delete_secret)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "instance"})
    async def recover_instance(
        server: str, cloud: str, scope: str = "forgedb", engine: str = "",
        catalog: str = "", dba_only: bool = False, profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Rebuild a lost conn blob from a live cloud resource (CLI: recover). cloud: gcp|aws|azure."""
        from forgedb.clouds.recover import recover_server

        cfg = load_settings(profile)
        out = await asyncio.to_thread(
            _capture, recover_server, server, cloud, cfg,
            scope=scope, engine_override=engine, catalog=catalog, dba_only=dba_only)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "instance"})
    async def rotate_credentials(
        server: str, scope: str = "", dba_only: bool = False, lfc_only: bool = False,
        users: str = "", profile: str = "default", ctx: Context | None = None,
    ) -> str:
        """Rotate DBA and/or LFC user passwords for SERVER (CLI: credentials rotate).

        users is a space/comma list to rotate a subset (default: all).
        """
        from forgedb.core import local_secrets as lsec
        from forgedb.core.rotate import resolve_rotate_fns, rotate_server

        cfg = load_settings(profile)
        rscope = scope or resolve_local_scope(cfg)
        user_list = [u for u in users.replace(",", " ").split() if u] or None

        def _do() -> None:
            blob = lsec.read(rscope, server)
            if not isinstance(blob, dict):
                raise SystemExit(f"no conn blob for '{server}' in scope '{rscope}'")
            cr, er, cc = resolve_rotate_fns(blob, cfg, server, rscope)
            rotate_server(rscope, server, cloud_reset_fn=cr, engine_rotate_fn=er,
                          can_connect_fn=cc, dba_only=dba_only, lfc_only=lfc_only,
                          users=user_list)

        out = await asyncio.to_thread(_capture, _do)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "instance"})
    async def rename_instance(
        server: str, new_name: str, old_scope: str = "", new_scope: str = "",
        profile: str = "default", ctx: Context | None = None,
    ) -> str:
        """Rename a local container, its data volume, and its secret (CLI: rename)."""
        from forgedb.core.rename import rename_container

        default_scope = resolve_local_scope(load_settings(profile))
        out = await asyncio.to_thread(
            _capture, rename_container,
            old_name=server, new_name=new_name,
            old_scope=old_scope or default_scope,
            new_scope=new_scope or default_scope)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "instance"})
    async def reap_cloud(
        local: bool = True, clouds: str = "", execute: bool = False,
        expired_only: bool = False, profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Find and optionally tear down forgedb cloud resources (CLI: prune).

        clouds: space/comma list of azure|aws|gcp. execute=False is a dry run.
        Always non-interactive (auto-confirms when execute=True).
        """
        from forgedb.clouds.reap import run_reap

        cfg = load_settings(profile)
        cloud_list = [c for c in clouds.replace(",", " ").split() if c]
        out = await asyncio.to_thread(
            _capture, run_reap, cfg, local=local, clouds=cloud_list,
            execute=execute, yes=True, managed_only=not expired_only)
        return json.dumps(out, indent=2)

    # ── Remote VM host provisioning ───────────────────────────────────────────

    @server.tool(meta={"group": "vm"})
    async def setup_vm_azure(
        profile: str = "default", epoch_pin: str = "", size: str = "lowest",
        cpu: int = 0, ram_gb: int = 0, disk_gb: int = 128, additional_cidrs: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Provision an Azure Ubuntu VM with Podman, no database (CLI: vm azure setup)."""
        from forgedb.providers import vm_azure

        cfg = load_settings(profile)
        out = await asyncio.to_thread(
            _capture, vm_azure.setup, cfg, epoch_pin=epoch_pin, size=size,
            cpu=cpu, ram_gb=ram_gb, disk_gb=disk_gb, additional_cidrs=additional_cidrs)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "vm"})
    async def teardown_vm_azure(
        profile: str = "default", server: str = "", epoch_pin: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Delete the Azure VM, NIC, and public IP (CLI: vm azure teardown)."""
        from forgedb.providers import vm_azure

        cfg = load_settings(profile)
        out = await asyncio.to_thread(
            _capture, vm_azure.teardown, cfg, epoch_pin=epoch_pin, server=server)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "vm"})
    async def setup_vm_gcp(
        profile: str = "default", epoch_pin: str = "", size: str = "lowest",
        cpu: int = 0, ram_gb: int = 0, disk_gb: int = 128, additional_cidrs: str = "",
        image_family: str = "ubuntu-2404-lts-amd64", ctx: Context | None = None,
    ) -> str:
        """Provision a GCE Ubuntu VM with Podman, no database (CLI: vm gcp setup)."""
        from forgedb.providers import vm_gcp

        cfg = load_settings(profile)
        out = await asyncio.to_thread(
            _capture, vm_gcp.setup, cfg, epoch_pin=epoch_pin, size=size,
            cpu=cpu, ram_gb=ram_gb, disk_gb=disk_gb,
            additional_cidrs=additional_cidrs, image_family=image_family)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "vm"})
    async def teardown_vm_gcp(
        profile: str = "default", server: str = "", epoch_pin: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Delete the GCE instance and its firewall rules (CLI: vm gcp teardown)."""
        from forgedb.providers import vm_gcp

        cfg = load_settings(profile)
        out = await asyncio.to_thread(
            _capture, vm_gcp.teardown, cfg, epoch_pin=epoch_pin, server=server)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "vm"})
    async def list_vms(scope: str = "forgedb", ctx: Context | None = None) -> str:
        """List all provisioned VMs (vmp secrets) (CLI: vm list)."""
        from forgedb.core import local_secrets as lsec

        vms = [
            {"instance_id": b.get("instance_id", b.get("name", "?")),
             "cloud": b.get("cloud", "?"), "host": b.get("host", "?"),
             "podman": bool(b.get("podman"))}
            for _, b in lsec.list_all(scope)
            if isinstance(b, dict) and b.get("db_type") == "vmp"
        ]
        return json.dumps({"count": len(vms), "vms": vms}, indent=2)

    @server.tool(meta={"group": "vm"})
    async def setup_remote_host(
        host: str, user: str = "", key_path: str = "", rootful: bool = True,
        uid: int = 1000, skip_install: bool = False, maven_proxy: str = "",
        profile: str = "default", ctx: Context | None = None,
    ) -> str:
        """Install Podman on a remote VM and register it as a vmp secret (CLI: setup setup-remote)."""
        from forgedb.cloudkit.identity import discover_user_prefix
        from forgedb.container.remote_setup import register_remote_host

        cfg = load_settings(profile)
        scope_val = getattr(getattr(cfg, "app", None), "secret_scope", "") or "forgedb"

        def _do() -> dict:
            return register_remote_host(
                host, scope=scope_val, user_prefix=discover_user_prefix(cfg),
                user=user, key_path=key_path, rootful=rootful, uid=uid,
                skip_install=skip_install, maven_proxy=maven_proxy)

        out = await asyncio.to_thread(_capture, _do)
        return json.dumps(out, indent=2)

    @server.tool(meta={"group": "vm"})
    async def verify_remote_host(
        host: str, user: str = "", key_path: str = "", ctx: Context | None = None,
    ) -> str:
        """Check Podman version and socket status on a remote host (CLI: setup verify-remote)."""
        from forgedb.container.remote_setup import verify_remote

        info = await asyncio.to_thread(
            verify_remote, host, user=user or None, key_path=key_path or None)
        return json.dumps(info, indent=2)

    # ── Scope & credentials maintenance ───────────────────────────────────────

    @server.tool(meta={"group": "config"})
    async def scope_status(profile: str = "default", ctx: Context | None = None) -> str:
        """Active local scope, per-scope blob counts, and orphaned scopes (CLI: scope status)."""
        from forgedb.core.maintenance import scope_status as _status

        cfg = load_settings(profile)
        report = _status(resolve_local_scope(cfg), resolve_databricks_scope(cfg))
        return json.dumps(report, indent=2)

    @server.tool(meta={"group": "config"})
    async def scope_migrate(
        from_scope: str, to_scope: str = "", dry_run: bool = False,
        delete_src: bool = False, profile: str = "default",
        ctx: Context | None = None,
    ) -> str:
        """Move all blobs from FROM_SCOPE to TO_SCOPE, remapping credentials (CLI: scope migrate)."""
        from forgedb.core.maintenance import scope_migrate as _migrate

        cfg = load_settings(profile)
        dst = to_scope or resolve_local_scope(cfg)
        try:
            result = await asyncio.to_thread(
                _migrate, from_scope, dst, dry_run=dry_run, delete_src=delete_src)
        except (ValueError, FileNotFoundError) as exc:
            return json.dumps({"ok": False, "error": str(exc)})
        return json.dumps(result, indent=2)

    @server.tool(meta={"group": "config"})
    async def credentials_export(scope: str = "", ctx: Context | None = None) -> str:
        """Export all stored passwords as JSON (CLI: credentials export). WARNING: plaintext secrets."""
        from forgedb.core.maintenance import credentials_export as _export

        return json.dumps(await asyncio.to_thread(_export, scope), indent=2)

    @server.tool(meta={"group": "config"})
    async def credentials_migrate(
        scope: str = "", dry_run: bool = False, ctx: Context | None = None,
    ) -> str:
        """Move inline blob passwords into the credentials backend (CLI: credentials migrate)."""
        from forgedb.core.maintenance import credentials_migrate as _migrate

        return json.dumps(await asyncio.to_thread(_migrate, scope, dry_run=dry_run), indent=2)

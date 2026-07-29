"""
forgedb.mcp.resources - read-only context resources.

    forgedb://connections/{scope}       locally-saved conn_blobs (no passwords)
    forgedb://history/recent            most recent 20 execution events
    forgedb://history/stats             timing stats by cloud + engine
    forgedb://platform                  host OS, arch, available runtimes
    forgedb://engines/compatibility     per-engine backend routing table
    forgedb://engines/available         engines usable given current runtime state
    forgedb://clouds/configured         which cloud CLIs are authenticated (az/aws/gcloud/databricks)
    forgedb://client/network            client's public IP, /32 CIDR, and firewall guidance

The three compute functions (platform_info, engines_compatibility,
compute_engines_available) are module-level so tests can call them directly
with synthetic inputs without needing a live FastMCP server.
"""
from __future__ import annotations

import json
import pathlib
import platform
import sys
from typing import Any


# ── Compute functions (module-level, testable directly) ───────────────────────

def platform_info() -> str:
    """Host platform details and available local container runtimes."""
    import subprocess

    os_name = sys.platform
    arch = platform.machine()
    is_macos = os_name == "darwin"
    is_linux = os_name == "linux"
    is_arm64 = arch in ("arm64", "aarch64")

    def _lima_running(vm_name: str) -> bool:
        """Return True only when the Lima VM is in Running state.

        limactl list exits 0 even for Stopped VMs (the VM just exists in
        the config), so we must check {{.Status}} explicitly.
        """
        try:
            r = subprocess.run(
                ["limactl", "list", "--format", "{{.Status}}", vm_name],
                capture_output=True, text=True, timeout=5,
            )
            return r.returncode == 0 and r.stdout.strip() == "Running"
        except Exception:
            return False

    # shutil.which uses the process PATH; LaunchAgents don't inherit brew PATH,
    # so resolve the absolute podman path via the runtime SSOT helper.
    from forgedb.container.runtime import podman_bin
    _podman_bin = podman_bin()
    # Check whether Podman Machine is actually running, not just installed.
    # `podman info` fails with a connection error when the machine is stopped.
    podman_native = False
    podman_machine_ssh_port = ""
    if _podman_bin:
        try:
            r = subprocess.run(
                [_podman_bin, "info", "--format", "{{.Host.OS}}"],
                capture_output=True, timeout=10,
            )
            podman_native = r.returncode == 0
        except Exception:
            pass
        if podman_native:
            try:
                import json as _json
                ri = subprocess.run(
                    [_podman_bin, "machine", "inspect"],
                    capture_output=True, text=True, timeout=10,
                )
                mi = _json.loads(ri.stdout or "[]")
                if mi:
                    podman_machine_ssh_port = str(mi[0].get("SSHConfig", {}).get("Port", ""))
            except Exception:
                pass

    # Detect stale gvproxy processes (symptom of unclean Podman Machine restart).
    # Two gvproxy processes can silently prevent `podman run` from working.
    gvproxy_info: dict = {"total": 0, "stale": 0, "stale_pids": []}
    if is_macos:
        try:
            import re as _re
            ps = subprocess.run(["ps", "ax", "-o", "pid,args"],
                                capture_output=True, text=True, timeout=10)
            stale_pids = []
            total = 0
            for line in ps.stdout.splitlines():
                if "gvproxy" not in line:
                    continue
                total += 1
                m = _re.search(r"-ssh-port\s+(\d+)", line)
                if m and podman_machine_ssh_port and m.group(1) != podman_machine_ssh_port:
                    stale_pids.append(int(line.strip().split()[0]))
            gvproxy_info = {
                "total": total,
                "stale": len(stale_pids),
                "stale_pids": stale_pids,
                "active_ssh_port": podman_machine_ssh_port or None,
                "healthy": total <= 1 and len(stale_pids) == 0,
            }
        except Exception:
            pass

    lima_qemu = False
    lima_vz = False
    if is_macos:
        lima_qemu = _lima_running("forgedb-qemu")
        lima_vz = _lima_running("forgedb-vz")

    # Active settings from the default cloudkit profile
    active_scope = "forgedb"
    shared_group_prefix = "forgedb"
    user_prefix = ""
    try:
        from forgedb.cloudkit import load_settings as _ls
        from forgedb.core.state import resolve_local_scope as _rls, resolve_shared_prefix as _rsp
        _cfg = _ls()
        active_scope = _rls(_cfg)
        shared_group_prefix = _rsp(_cfg)
        user_prefix = getattr(_cfg.app, "user_prefix", "") or ""
    except Exception:
        pass

    return json.dumps({
        "os": os_name, "arch": arch, "python": sys.version.split()[0],
        "is_macos": is_macos, "is_linux": is_linux, "is_arm64": is_arm64,
        "runtimes": {
            "podman_native": podman_native,
            "lima_qemu": lima_qemu,
            "lima_vz": lima_vz,
        },
        # Platform model: Linux → native-podman, macOS → lima-rosetta2-podman (default).
        # Use explicit --target lima-qemu-podman for full x86 QEMU emulation.
        "auto_target": (
            "lima-rosetta2-podman" if is_macos else
            "native-podman" if is_linux else
            "unknown"
        ),
        "gvproxy": gvproxy_info,
        "active_scope": active_scope,
        "shared_group_prefix": shared_group_prefix,
        "user_prefix": user_prefix or "(auto)",
    }, indent=2)


def engines_compatibility() -> str:
    """Per-engine backend routing table — podman targets, cloud backends, and version info."""
    from forgedb.core.versions import (
        get_image, get_source, resolve_version, MANAGED_ALIASES, SOURCES,
        _raw as _yaml,
    )

    def _safe_image(db_type: str) -> str:
        try:
            return get_image(db_type, "lts")
        except Exception:
            return ""

    is_macos = sys.platform == "darwin"
    is_arm64 = platform.machine() in ("arm64", "aarch64")

    engine_map = [
        ("mysql", "mysql"),
        ("pg", "postgres"),
        ("mssql", "sqlserver"),
        ("oracle", "oracle"),
        ("db2", "db2"),
        ("mariadb", "mariadb"),
        ("mongo", "mongodb"),
        ("ifx", "informix"),
    ]

    # azure_vm support lives in provider code (context.py), not in engines.yaml
    # managed aliases, so we track it separately by db_type.
    _AZURE_VM_ENGINES: set[str] = {"mysql", "sqlserver", "mariadb"}

    def _version_info(db_type: str) -> dict:
        """lts/latest aliases, all named versions, and stability warnings."""
        # SOURCES[engine] is a list[EngineSource] ordered by engines.yaml sources.
        # The DEFAULT image for `version=lts`/no `--source` comes from the engine's
        # configured default_source (get_source), NOT the first listed source —
        # e.g. oracle lists oci first but defaults to gvenzl.
        eng_sources: list = SOURCES.get(db_type, [])
        try:
            default_src = get_source(db_type)
        except Exception:
            default_src = eng_sources[0] if eng_sources else None
        lts_ver    = default_src.lts    if default_src else ""
        latest_ver = default_src.latest if default_src else ""

        # Collect all explicitly named version keys across all sources.
        all_versions: list[str] = []
        seen: set[str] = set()
        for src in eng_sources:
            for v in src.versions:
                if v not in seen:
                    all_versions.append(v)
                    seen.add(v)

        # Actual container image ref per (version, source) so agents see exactly
        # what gets pulled — and the default image used when version is omitted.
        images: list[dict] = []
        for src in eng_sources:
            for vkey, ispec in src.versions.items():
                images.append({
                    "version": vkey, "source": src.name, "ref": ispec.ref,
                })
        default_image = ""
        if default_src:
            try:
                default_image = default_src.image("lts")
            except Exception:
                default_image = ""

        # Extract not_stable test_notes from the raw YAML so users know which
        # version+deployment combinations are known-broken before they provision.
        warnings: list[dict] = []
        specs_raw = (_yaml.get("engines") or {}).get(db_type, {}).get("specs") or {}
        for ver_key, spec_data in specs_raw.items():
            for note in (spec_data.get("test_notes") or []):
                if note.get("status") == "not_stable":
                    entry: dict = {
                        "version": ver_key,
                        "deployment": note.get("container", ""),
                        "status": "not_stable",
                    }
                    if note.get("workaround"):
                        entry["workaround"] = note["workaround"].strip()
                    warnings.append(entry)

        return {
            "lts": lts_ver,
            "latest": latest_ver,
            "available": all_versions,
            "default_source": default_src.name if default_src else "",
            "default_image": default_image,
            "images": images,
            "stability_warnings": warnings,
        }

    # Human-readable label and CLI/MCP backend slug per engines.yaml managed key.
    _MANAGED_LABEL: dict[str, str] = {
        "aws_rds":              "aws-rds",
        "aws_aurora":           "aws-aurora",
        "gcp_cloud_sql":        "gcp-cloud-sql",
        "azure_flex":           "azure-flexible",
        "azure_sql":            "azure-sql",
        "azure_sql_mi":         "azure-sql-mi",
        "databricks_lakebase":  "databricks-lakebase",
    }

    # Official docs for available versions per (yaml_slug, db_type).
    # Use (slug, "") as a fallback when a slug has only one engine.
    _VERSION_DOCS: dict[tuple[str, str], str] = {
        # AWS RDS — per-engine user guide pages
        ("aws_rds", "mysql"):
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.html",
        ("aws_rds", "postgres"):
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_PostgreSQL.html",
        ("aws_rds", "sqlserver"):
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_SQLServer.html",
        ("aws_rds", "oracle"):
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_Oracle.html",
        ("aws_rds", "db2"):
            "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/CHAP_Db2.html",
        # AWS Aurora — per-engine release notes
        ("aws_aurora", "mysql"):
            "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraMySQLReleaseNotes/",
        ("aws_aurora", "postgres"):
            "https://docs.aws.amazon.com/AmazonRDS/latest/AuroraPostgreSQLReleaseNotes/",
        # GCP Cloud SQL — per-engine version pages
        ("gcp_cloud_sql", "mysql"):
            "https://cloud.google.com/sql/docs/mysql/db-versions",
        ("gcp_cloud_sql", "postgres"):
            "https://cloud.google.com/sql/docs/postgres/db-versions",
        ("gcp_cloud_sql", "sqlserver"):
            "https://cloud.google.com/sql/docs/sqlserver/db-versions",
        # Azure Flexible Server — per-engine supported-versions pages
        ("azure_flex", "mysql"):
            "https://learn.microsoft.com/azure/mysql/flexible-server/concepts-supported-versions",
        ("azure_flex", "postgres"):
            "https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-supported-versions",
        # Azure SQL (PaaS) and MI — release notes / what's new
        ("azure_sql", ""):
            "https://learn.microsoft.com/azure/azure-sql/database/doc-changes-updates-release-notes-whats-new",
        ("azure_sql_mi", ""):
            "https://learn.microsoft.com/azure/azure-sql/managed-instance/doc-changes-updates-release-notes-whats-new",
        # Azure VM — point to the engine's own docs; Azure just runs stock software
        ("azure_vm", "mysql"):
            "https://dev.mysql.com/doc/relnotes/mysql/en/",
        ("azure_vm", "sqlserver"):
            "https://learn.microsoft.com/sql/sql-server/what-s-new-in-sql-server-2022",
        ("azure_vm", "mariadb"):
            "https://mariadb.com/kb/en/release-notes/",
        # Databricks Lakebase
        ("databricks_lakebase", ""):
            "https://docs.databricks.com/aws/en/database-instances/",
    }

    def _cloud_backends(db_type: str) -> list[dict]:
        managed = MANAGED_ALIASES.get(db_type, {})
        backends: list[dict] = []
        for slug in sorted(managed):
            cell = managed[slug]
            docs = (
                _VERSION_DOCS.get((slug, db_type))
                or _VERSION_DOCS.get((slug, ""))
                or ""
            )
            backends.append({
                "backend": _MANAGED_LABEL.get(slug, slug),
                "yaml_slug": slug,
                "lts_version": cell.get("lts", ""),
                "latest_version": cell.get("latest", ""),
                "version_docs": docs,
            })
        if db_type in _AZURE_VM_ENGINES:
            docs = _VERSION_DOCS.get(("azure_vm", db_type)) or ""
            backends.append({
                "backend": "azure-vm",
                "yaml_slug": "azure_vm",
                "lts_version": "",
                "latest_version": "",
                "version_docs": docs,
            })
        return backends

    def _compat(service: str, db_type: str) -> dict:
        try:
            spec = resolve_version(db_type, "lts")
        except Exception:
            return {"service": service, "error": "version lookup failed"}

        arm64_native = spec.arm64_native
        macos_backend = spec.macos_backend
        requires_x86_64v2 = spec.requires_x86_64v2

        supported: list[str] = []
        notes: list[str] = []

        if not is_macos:
            supported = ["native-podman"]
            if requires_x86_64v2 and is_arm64:
                notes.append(
                    "requires x86-64-v2 features; use QEMU on ARM64 Linux",
                )
        else:
            if arm64_native:
                supported = ["lima-rosetta2-podman"]
                notes.append("ARM64 native image (Lima VZ runs it natively)")
            else:
                supported = ["lima-rosetta2-podman", "lima-qemu-podman"]
                notes.append(
                    "x86-64 only image; runs under Rosetta in Lima VZ VM (default) "
                    "or under QEMU with --target lima-qemu-podman",
                )

        vi = _version_info(db_type)
        return {
            "service": service, "db_type": db_type,
            "versions": vi,
            "arm64_native": arm64_native,
            "macos_backend": macos_backend,
            "requires_x86_64v2": requires_x86_64v2,
            "podman_targets": supported,
            "cloud_backends": _cloud_backends(db_type),
            "notes": "; ".join(notes) if notes else "no restrictions",
        }

    # Spark engines run on both Linux (native-podman) and macOS (lima-rosetta2-podman).
    spark_default_targets = ["lima-rosetta2-podman"] if is_macos else ["native-podman"]
    spark_engines = [
        {
            "service": "spark",
            "db_type": "spark",
            "lts_version": "3.x",
            "default_image": _safe_image("spark"),
            "arm64_native": True,
            "requires_x86_64v2": False,
            "podman_targets": spark_default_targets,
            "cloud_backends": [],
            "notes": (
                "Delta Lake Thrift Server; "
                "--driver-memory 512m minimum; 12 GB recommended"
            ),
        },
        {
            "service": "spark_uc",
            "db_type": "spark_uc",
            "lts_version": "3.x",
            "default_image": _safe_image("spark_uc"),
            "arm64_native": True,
            "requires_x86_64v2": False,
            "podman_targets": spark_default_targets,
            "cloud_backends": [],
            "notes": (
                "Spark + OSS Unity Catalog sidecar; two-container engine; "
                "12 GB recommended for concurrent use"
            ),
        },
    ]

    engines = [_compat(svc, db) for svc, db in engine_map] + spark_engines
    return json.dumps({
        "platform": {"os": sys.platform, "arch": platform.machine()},
        "version_usage": (
            "Every setup_* tool takes a 'version' argument. Omit it (defaults to "
            "'lts') to get the default_image shown per engine, pass 'latest' for "
            "the newest pinned build, or pass a specific version key from "
            "versions.available (e.g. '8.0', '2022', '23ai') to pull that exact "
            "image. The 'images' list shows the precise ref each version+source "
            "pulls. forgedb pins a curated set of versions — only keys listed in "
            "versions.available are accepted."
        ),
        "engines": engines,
    }, indent=2)


def compute_engines_available(platform_json: str, compat_json: str) -> str:
    """Cross-join platform runtime state with engine compatibility.

    Accepts the JSON strings produced by platform_info() and
    engines_compatibility() so it can be called directly in tests with
    synthetic platform data (e.g. simulate Lima QEMU being offline).
    """
    plat = json.loads(platform_json)
    compat = json.loads(compat_json)

    # Map runtime keys (podman_native/lima_qemu/lima_vz) to canonical target names.
    _RUNTIME_TO_TARGET = {
        "podman_native": "native-podman",
        "lima_qemu": "lima-qemu-podman",
        "lima_vz": "lima-rosetta2-podman",
    }
    runtimes: dict[str, bool] = plat["runtimes"]
    available_targets = {
        _RUNTIME_TO_TARGET[k]
        for k, up in runtimes.items()
        if up and k in _RUNTIME_TO_TARGET
    }

    result: list[dict] = []
    for eng in compat["engines"]:
        podman: list[str] = eng.get("podman_targets", eng.get("supported_targets", []))
        reachable = [t for t in podman if t in available_targets]
        cloud_backends: list[dict] = eng.get("cloud_backends", [])
        if reachable:
            result.append({
                "service": eng["service"],
                "available": True,
                "podman_targets": reachable,
                "cloud_backends": cloud_backends,
                "notes": eng.get("notes", ""),
            })
        else:
            unavailable_targets = ", ".join(podman) if podman else "none"
            running = ", ".join(sorted(available_targets)) or "none"
            result.append({
                "service": eng["service"],
                "available": False,
                "podman_targets": [],
                "cloud_backends": cloud_backends,
                "reason": (
                    f"podman requires {unavailable_targets}; "
                    f"running: {running}"
                ),
            })

    return json.dumps({"platform": plat, "engines": result}, indent=2)


def client_network_info() -> str:
    """Return this MCP server's public IP and firewall guidance for the calling agent.

    IMPORTANT — two distinct IP contexts exist:

    mcp_server_ip: the public IP of the machine running THIS MCP server.
      - If the server is local (same machine as the user), this is the laptop IP
        and it is auto-added to the database firewall during every setup_* call.
      - If the server is deployed remotely (e.g. Databricks Apps, SSE server),
        this is the server's egress IP — NOT the calling agent's IP.
        The caller's machine will still be blocked unless they provide their own IP.

    caller_ip: the IP of whoever will actually CONNECT to the database.
      - The calling agent MUST ask the user for this if it cannot be assumed
        equal to mcp_server_ip.
      - This resource cannot determine caller_ip automatically.

    The prompt instructs the agent to ask for caller_ip before provisioning any
    cloud database, confirm it will be added to the firewall, and warn about
    split tunneling and Databricks serverless egress.
    """
    ip = ""
    ip_error = ""
    _IP_SERVICES = [
        "https://api.ipify.org",
        "https://ifconfig.me",
        "http://ipv4.icanhazip.com",
        "https://checkip.amazonaws.com",
    ]
    for url in _IP_SERVICES:
        try:
            import urllib.request
            ip = urllib.request.urlopen(url, timeout=5).read().decode().strip()
            if ip:
                break
        except Exception as exc:
            ip_error = str(exc)

    result: dict = {
        "mcp_server_ip":   ip or None,
        "mcp_server_cidr": f"{ip}/32" if ip else None,
        "discovery_error": ip_error if not ip else None,
        "caller_ip": None,
        "caller_ip_note": (
            "caller_ip is always null — this MCP server cannot determine the "
            "calling agent's IP. The agent MUST ask the user: "
            "'What is your machine's public IP?' before provisioning a cloud "
            "database. If the MCP server is running locally on the user's machine, "
            "mcp_server_ip == caller_ip and no extra input is needed. "
            "If the MCP server is deployed remotely, they differ."
        ),
        "firewall_notes": {
            "auto_added_during_setup": (
                "Every cloud provider (Azure Flexible/SQL/MI/VM, AWS RDS/Aurora, "
                "GCP Cloud SQL) automatically adds mcp_server_cidr to the database "
                "firewall during setup_*. If caller_ip differs from mcp_server_ip, "
                "the caller must manually add their /32 after provisioning."
            ),
            "how_caller_discovers_their_ip": (
                "Ask the user to run in their terminal: "
                "curl -s https://api.ipify.org && echo"
            ),
            "split_tunneling_warning": (
                "On a corporate VPN, mcp_server_ip may differ from the IP the cloud "
                "provider sees for API calls (split tunneling). "
                "Verify: compare api.ipify.org vs checkip.amazonaws.com — "
                "different values = split tunneling. Add both /32s to be safe."
            ),
            "databricks_serverless_egress": (
                "Databricks serverless uses a rotating NAT64 egress pool. "
                "Whitelist the entire /24 of the observed egress IP "
                "(e.g. 20.96.41.141 → 20.96.41.0/24). "
                "Discover from a serverless %sh cell: curl -s https://api.ipify.org"
            ),
            "rule_name_pattern": "my-ip-YYYYMMDD (e.g. my-ip-20260518)",
        },
    }
    return json.dumps(result, indent=2)


def cloud_auth_status() -> str:
    """Check which cloud CLIs are authenticated and return identity summaries.

    Runs fast, non-mutating identity commands for each cloud (az, aws, gcloud,
    databricks).  A cloud is marked configured=True only when the CLI exits 0
    and returns a usable identity string.  All exceptions are caught — a
    missing binary or expired token simply sets configured=False.

    Databricks is checked by reading ~/.databrickscfg for named profiles with a
    host entry; no network call is needed.
    """
    import configparser
    import shutil
    import subprocess

    _TIMEOUT = 8  # seconds per check — generous enough for SSO token refresh

    def _run(*cmd: str) -> tuple[bool, str]:
        """Return (ok, output) for a CLI identity command."""
        try:
            r = subprocess.run(
                list(cmd), capture_output=True, text=True, timeout=_TIMEOUT,
            )
            out = r.stdout.strip()
            return r.returncode == 0 and bool(out), out
        except Exception:
            return False, ""

    # ── Azure ─────────────────────────────────────────────────────────────────
    # az --output tsv on an array puts each value on its own line.
    azure: dict = {"configured": False, "cli": "az"}
    if shutil.which("az"):
        ok, out = _run("az", "account", "show",
                       "--query", "[name, id, user.name]",
                       "--output", "tsv")
        if ok:
            parts = [p.strip() for p in out.splitlines() if p.strip()]
            azure = {
                "configured": True,
                "cli": "az",
                "subscription_name": parts[0] if len(parts) > 0 else "",
                "subscription_id":   parts[1] if len(parts) > 1 else "",
                "user":              parts[2] if len(parts) > 2 else "",
            }
        else:
            azure["reason"] = "az account show failed (run: az login)"
    else:
        azure["reason"] = "az CLI not found"

    # ── AWS ───────────────────────────────────────────────────────────────────
    aws: dict = {"configured": False, "cli": "aws"}
    if shutil.which("aws"):
        ok, out = _run("aws", "sts", "get-caller-identity",
                       "--query", "[Account, UserId, Arn]",
                       "--output", "text")
        if ok:
            parts = [p.strip() for p in out.split("\t") if p.strip()]
            aws = {
                "configured": True,
                "cli": "aws",
                "account":  parts[0] if len(parts) > 0 else "",
                "user_id":  parts[1] if len(parts) > 1 else "",
                "arn":      parts[2] if len(parts) > 2 else "",
            }
        else:
            aws["reason"] = "aws sts get-caller-identity failed (no credentials?)"
    else:
        aws["reason"] = "aws CLI not found"

    # ── GCP ───────────────────────────────────────────────────────────────────
    gcp: dict = {"configured": False, "identity": None, "cli": "gcloud"}
    if shutil.which("gcloud"):
        ok_proj, project = _run("gcloud", "config", "get-value", "project")
        ok_acct, account = _run("gcloud", "config", "get-value", "core/account")
        if ok_proj or ok_acct:
            gcp = {
                "configured": True,
                "cli": "gcloud",
                "project": project,
                "account": account,
            }
        else:
            gcp["reason"] = "gcloud config not set (run: gcloud init)"
    else:
        gcp["reason"] = "gcloud CLI not found"

    # ── Databricks ────────────────────────────────────────────────────────────
    databricks: dict = {"configured": False, "cli": "databricks"}
    _cfg_path = pathlib.Path.home() / ".databrickscfg"
    if _cfg_path.exists():
        cfg = configparser.ConfigParser()
        try:
            cfg.read(_cfg_path)
            profiles = []
            for section in cfg.sections():
                host = cfg.get(section, "host", fallback="")
                if host:
                    profiles.append({
                        "profile": section,
                        "host": host,
                        "auth_type": (
                            "pat" if cfg.get(section, "token", fallback="")
                            else "oauth" if cfg.get(section, "client_id", fallback="")
                            else "unknown"
                        ),
                    })
            if profiles:
                databricks = {
                    "configured": True,
                    "cli": "databricks",
                    "profiles": profiles,
                }
            else:
                databricks["reason"] = "~/.databrickscfg exists but has no profiles with a host"
        except Exception as exc:
            databricks["reason"] = f"could not parse ~/.databrickscfg: {exc}"
    else:
        databricks["reason"] = "~/.databrickscfg not found (run: databricks configure)"

    return json.dumps({
        "azure":      azure,
        "aws":        aws,
        "gcp":        gcp,
        "databricks": databricks,
    }, indent=2)


# ── Registration ──────────────────────────────────────────────────────────────

def register_resources(server: Any) -> None:
    @server.resource("forgedb://connections/{scope}")
    def list_connections(scope: str) -> str:
        """List locally-saved connection blobs for a scope (no password fields)."""
        from forgedb.core.local_secrets import list_all

        result = []
        for name, blob in list_all(scope):
            safe = {
                k: v for k, v in blob.items()
                if "password" not in k.lower() and "secret" not in k.lower()
            }
            result.append({"name": name, **safe})
        return json.dumps(result, indent=2, default=str)

    @server.resource("forgedb://history/recent")
    def recent_history() -> str:
        """Most recent 20 execution events across all instances."""
        from forgedb.core.history import recent_events
        return json.dumps(recent_events(20), indent=2, default=str)

    @server.resource("forgedb://history/stats")
    def timing_stats() -> str:
        """Average / min / max elapsed seconds for setup operations, by cloud + engine."""
        from forgedb.core.history import flow_timing_stats
        return json.dumps(flow_timing_stats(), indent=2, default=str)

    server.resource("forgedb://platform")(platform_info)
    server.resource("forgedb://engines/compatibility")(engines_compatibility)
    server.resource("forgedb://clouds/configured")(cloud_auth_status)
    server.resource("forgedb://client/network")(client_network_info)

    @server.resource("forgedb://engines/available")
    def engines_available() -> str:
        """Engines available RIGHT NOW given running local runtimes.

        Cross-joins forgedb://platform runtime availability with
        forgedb://engines/compatibility supported_targets to produce a
        ready-to-use list. Engines whose only supported target is not currently
        running are marked unavailable with a reason.

        Use this instead of manually cross-referencing platform + compatibility.
        """
        return compute_engines_available(platform_info(), engines_compatibility())

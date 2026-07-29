"""
forgedb.system — Local environment prerequisite check and setup.

Ported from azure_png_demo/cli/setup_local_env.py.

Checks and optionally installs:
  - Container runtime   : podman, limactl (macOS), qemu (Apple Silicon)
  - Cloud CLIs          : az, gcloud, databricks, aws
  - Database clients    : mysql, psql, sqlcmd, sqlplus
  - Cloud auth status   : verifies each CLI is logged in

Usage (via CLI):
    forgedb system check          # read-only status report
    forgedb system setup          # status + offer to brew-install missing tools (macOS)
                                  # or print apt/curl hints (Ubuntu)
    forgedb system auth           # auth status only (no install)
    forgedb system aliases        # print recommended shell aliases
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from forgedb.core.console import _fail, _info, _ok, _step, _warn
from forgedb.container.runtime_identity import (
    BACKEND_LIMA_ROSETTA2_PODMAN,
    CONNECTION_LIMA_QEMU_PODMAN,
    CONNECTION_LIMA_ROSETTA2_PODMAN,
    normalize_target,
)

# ── Platform ──────────────────────────────────────────────────────────────────

IS_MACOS = platform.system() == "Darwin"
IS_APPLE_SILICON = IS_MACOS and platform.machine() == "arm64"
IS_LINUX = platform.system() == "Linux"


def linux_family() -> str:
    """Return the Linux distro family from /etc/os-release.

    Returns one of:
      "debian"  — Ubuntu, Debian, Linux Mint, Pop!_OS, etc.
      "rhel"    — RHEL, CentOS, Fedora, Rocky, AlmaLinux, etc.
      "unknown" — anything else or non-Linux host

    Reading /etc/os-release is the portable standard; it ships on all modern
    distros and is specified by the os-release(5) man page / freedesktop.org.
    We check both ID and ID_LIKE so derived distros (e.g. Ubuntu → debian,
    Fedora → rhel) are correctly classified.
    """
    if not IS_LINUX:
        return "unknown"
    try:
        text = Path("/etc/os-release").read_text()
    except OSError:
        return "unknown"
    ids: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("ID=", "ID_LIKE=")):
            _, _, value = line.partition("=")
            value = value.strip().strip('"').lower()
            ids.update(value.split())
    debian_ids = {"debian", "ubuntu", "linuxmint", "pop", "elementary", "kali", "raspbian"}
    rhel_ids = {"rhel", "centos", "fedora", "rocky", "almalinux", "ol", "amzn", "sles"}
    if ids & debian_ids:
        return "debian"
    if ids & rhel_ids:
        return "rhel"
    return "unknown"


def _host_ncpu() -> int:
    """Return logical CPU count on the host."""
    if not IS_MACOS:
        return 4
    try:
        return int(subprocess.check_output(["sysctl", "-n", "hw.ncpu"]).strip())
    except Exception:
        return 4


def _lima_default_cpus() -> int:
    """Return half the host logical CPUs for the Lima VM (minimum 1)."""
    return max(1, _host_ncpu() // 2)


def _lima_default_memory_gib() -> int:
    """Return half the host RAM in GiB for the Lima VM, floored at 4."""
    if not IS_MACOS:
        return 4
    try:
        total_bytes = int(
            subprocess.check_output(["sysctl", "-n", "hw.memsize"]).strip()
        )
        half_gib = total_bytes // (1024**3) // 2
        return max(half_gib, 4)
    except Exception:
        return 12


LIMA_ROSETTA2_CPUS = _lima_default_cpus()
LIMA_ROSETTA2_MEMORY_GIB = _lima_default_memory_gib()


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)


def _check_cmd(name: str) -> bool:
    return shutil.which(name) is not None


def _find_binary(binary: str, brew_pkg: str) -> str | None:
    """Return path to binary, checking keg-only Homebrew locations as fallback."""
    found = shutil.which(binary)
    if found:
        return found
    if IS_MACOS:
        # Keg-only formulae (mysql-client, libpq) are not on PATH by default.
        # Check common Homebrew prefix locations.
        for prefix in ("/opt/homebrew", "/usr/local"):
            keg = Path(prefix) / "opt" / brew_pkg / "bin" / binary
            if keg.exists():
                return str(keg)
    return None


def _tool_version(binary: str, flag: str = "--version") -> str:
    """Return the first line of `binary <flag>`, or '?'."""
    r = _run([binary, flag])
    out = (r.stdout or r.stderr).strip()
    return out.split("\n")[0] if out else "?"


# ── Brewfile bootstrap helper ─────────────────────────────────────────────────


def _maybe_brew_bundle() -> bool:
    """Run `brew bundle --file Brewfile` from repository root by default.

    Returns True when the command ran and succeeded, otherwise False.
    """
    if not IS_MACOS:
        return False
    if not _check_cmd("brew"):
        _fail("brew not found — install Homebrew first: https://brew.sh")
        return False
    repo_root = Path(__file__).resolve().parents[2]
    brewfile = repo_root / "Brewfile"
    if not brewfile.exists():
        return False

    _trust_brewfile_taps(brewfile)

    cmd = ["brew", "bundle", "--file", str(brewfile), "--no-upgrade"]
    print(f"  Running: {' '.join(cmd)}", flush=True)
    env = dict(os.environ)
    # msodbcsql18/mssql-tools18 prompt for EULA acceptance unless this is set.
    env.setdefault("HOMEBREW_ACCEPT_EULA", "Y")
    # Keep this scoped to this brew subprocess; do not mutate user shell env.
    env.setdefault("HOMEBREW_NO_AUTO_UPDATE", "1")
    r = subprocess.run(cmd, cwd=str(repo_root), env=env)
    if r.returncode != 0:
        _fail("brew bundle failed")
        return False
    _ok("brew bundle completed")
    return True


def _trust_brewfile_taps(brewfile: Path) -> None:
    """Best-effort trust for taps referenced by this repository Brewfile."""
    tap_re = re.compile(r'^\s*tap\s+"([^"]+)"\s*$')
    taps: list[str] = []
    for line in brewfile.read_text().splitlines():
        m = tap_re.match(line)
        if m:
            taps.append(m.group(1))
    for tap in sorted(set(taps)):
        # Ensure the tap is present, then trust it for brew bundle.
        subprocess.run(["brew", "tap", tap], capture_output=True, text=True)
        trust = subprocess.run(["brew", "trust", tap], capture_output=True, text=True)
        if trust.returncode == 0:
            _ok(f"brew tap trusted: {tap}")
        else:
            _warn(f"brew tap not trusted automatically: {tap}")
            detail = (trust.stderr or trust.stdout).strip()
            if detail:
                _info(detail.splitlines()[-1])


# ── Step: Container runtime prerequisites ─────────────────────────────────────


def step_runtime() -> bool:
    """Check required container runtime tools."""
    _step("Container runtime")
    runtime_ok = True

    # podman — always required
    if _check_cmd("podman"):
        _ok(f"podman — {_tool_version('podman')}")
    else:
        _fail("podman — NOT FOUND")
        if IS_MACOS:
            _info("Install by running: brew bundle --file Brewfile")
        elif IS_LINUX and linux_family() == "debian":
            _info("Install:  sudo apt install -y podman uidmap slirp4netns")
        elif IS_LINUX and linux_family() == "rhel":
            _info("Install:  sudo dnf install -y podman")
        else:
            _info("Install: https://podman.io/getting-started/installation")
        runtime_ok = False

    # limactl — required on macOS (Lima VMs back the Podman VMs); N/A on Linux
    if _check_cmd("limactl"):
        _ok(f"limactl — {_tool_version('limactl')}")
    elif IS_APPLE_SILICON:
        _fail("limactl — NOT FOUND (required on Apple Silicon for the forgedb-qemu VM)")
        runtime_ok = False
    elif IS_MACOS:
        _warn("limactl — not installed (optional on Intel Mac)")
        _info("Install by running: brew bundle --file Brewfile")

    # qemu — needed for x86_64 images on Apple Silicon
    if _check_cmd("qemu-system-x86_64"):
        _ok(f"qemu — {_tool_version('qemu-system-x86_64')}")
    elif IS_APPLE_SILICON:
        _warn(
            "qemu-system-x86_64 — NOT FOUND (needed for Oracle 19c/21c, SQL Server, DB2)"
        )
        runtime_ok = False

    # lima-additional-guestagents — required for QEMU VMs on Apple Silicon
    if IS_APPLE_SILICON and _check_cmd("limactl"):
        cellar = Path("/opt/homebrew/Cellar/lima-additional-guestagents")
        versions = sorted(cellar.iterdir()) if cellar.exists() else []
        if versions:
            _ok(f"lima-additional-guestagents — {versions[-1].name}")
        else:
            _warn("lima-additional-guestagents — NOT FOUND (required for QEMU VMs)")
            runtime_ok = False

    # Platform summary
    if IS_APPLE_SILICON:
        _ok(f"macOS {platform.mac_ver()[0]}  arch=arm64 (Apple Silicon)")
        _info("forgedb VZ target  : MySQL, PostgreSQL, MariaDB, MongoDB, Oracle 23ai")
        _info("forgedb QEMU target: Oracle 19c/21c, SQL Server, DB2, Informix")
    elif IS_MACOS:
        _ok(f"macOS {platform.mac_ver()[0]}  arch=x86_64 (Intel)")
        _info("All x86_64 images run natively — QEMU target optional")
    else:
        _ok(f"Linux {platform.machine()} — containers run natively via host Podman")

    return runtime_ok


# ── Step: Cloud CLIs and database clients ─────────────────────────────────────
#
# Each tool entry is a dataclass so hint fields are named rather than positional.
# Adding RedHat support later = fill in `rhel_hint` / `rhel_path_note`.

@dataclass
class _Tool:
    binary: str
    label: str
    # macOS Homebrew
    brew_pkg: str = ""
    brew_tap: str = ""
    brew_path_note: str = ""  # keg-only PATH export
    # Debian/Ubuntu
    debian_hint: str = ""       # one or two lines shown when missing
    debian_path_note: str = ""  # optional PATH export for the shell
    # RHEL/Fedora — stub for now; fill in to add RedHat support
    rhel_hint: str = ""
    rhel_path_note: str = ""
    # Manual / vendor download (all platforms)
    manual_url: str = ""        # if set, shown as "Download: <url>" fallback


_CLOUD_TOOLS: list[_Tool] = [
    _Tool(
        binary="az",
        label="Azure CLI",
        brew_pkg="azure-cli",
        debian_hint="curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash",
        rhel_hint="# see https://learn.microsoft.com/cli/azure/install-azure-cli-linux",
    ),
    _Tool(
        binary="aws",
        label="AWS CLI",
        brew_pkg="awscli",
        debian_hint=(
            "curl 'https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip'"
            " -o /tmp/awscliv2.zip && unzip /tmp/awscliv2.zip -d /tmp"
            " && sudo /tmp/aws/install"
        ),
        rhel_hint="# see https://docs.aws.amazon.com/cli/latest/userguide/install-cliv2-linux.html",
    ),
    _Tool(
        binary="databricks",
        label="Databricks CLI",
        brew_pkg="databricks/tap/databricks",
        brew_tap="databricks/tap",
        debian_hint="curl -fsSL https://raw.githubusercontent.com/databricks/setup-cli/main/install.sh | sudo sh",
        rhel_hint="# see https://docs.databricks.com/dev-tools/cli/install.html",
    ),
    _Tool(
        binary="gcloud",
        label="Google Cloud SDK",
        brew_pkg="gcloud-cli",
        debian_hint="curl https://sdk.cloud.google.com | bash  # then restart shell",
        rhel_hint="# see https://cloud.google.com/sdk/docs/install#rpm",
    ),
]

_DB_CLIENTS: list[_Tool] = [
    _Tool(
        binary="mysql",
        label="MySQL client (mysql)",
        brew_pkg="mysql-client",
        brew_path_note="export PATH=$(brew --prefix)/opt/mysql-client/bin:$PATH",
        debian_hint="sudo apt install -y mysql-client",
        rhel_hint="sudo dnf install -y mysql",
    ),
    _Tool(
        binary="psql",
        label="PostgreSQL client (psql)",
        brew_pkg="libpq",
        brew_path_note="export PATH=$(brew --prefix)/opt/libpq/bin:$PATH",
        debian_hint="sudo apt install -y postgresql-client",
        rhel_hint="sudo dnf install -y postgresql",
    ),
    _Tool(
        binary="sqlcmd",
        label="SQL Server client (sqlcmd)",
        brew_pkg="mssql-tools18",
        brew_tap="microsoft/mssql-release",
        debian_hint="# see https://learn.microsoft.com/sql/linux/sql-server-linux-setup-tools",
        rhel_hint="# see https://learn.microsoft.com/sql/linux/sql-server-linux-setup-tools",
    ),
    _Tool(
        binary="sqlplus",
        label="Oracle SQL*Plus",
        brew_pkg="instantclient-sqlplus",
        brew_tap="InstantClientTap/instantclient",
        manual_url="https://www.oracle.com/database/technologies/instant-client/linux-x86-64-downloads.html",
    ),
]

_MANUAL_CLIENTS: list[_Tool] = [
    _Tool(
        binary="db2",
        label="IBM Db2 client (db2)",
        manual_url="https://www.ibm.com/support/pages/download-ibm-data-server-client-packages",
    ),
]


def _install_hints(tool: _Tool) -> list[str]:
    """Return install hint lines for a missing tool on the current platform.

    macOS      → brew bundle hint
    Linux/debian → apt/curl hint (may be multi-line; split on newlines)
    Linux/rhel   → stub message pointing to vendor docs
    Linux/unknown → generic message
    Falls back to manual_url for any platform when no platform hint is set.
    """
    hints: list[str] = []
    if IS_MACOS:
        hints.append("Install by running: brew bundle --file Brewfile")
        if tool.brew_path_note:
            hints.append("Add to ~/.zshrc (or ~/.bashrc):")
            hints.append(f"  {tool.brew_path_note}")
    elif IS_LINUX:
        fam = linux_family()
        if fam == "debian":
            if tool.debian_hint:
                hints.append(f"Install:  {tool.debian_hint}")
                if tool.debian_path_note:
                    hints.append("Add to ~/.bashrc:")
                    hints.append(f"  {tool.debian_path_note}")
            elif tool.manual_url:
                hints.append(f"Download: {tool.manual_url}")
            else:
                hints.append("Install: see vendor documentation")
        elif fam == "rhel":
            if tool.rhel_hint:
                hints.append(f"Install:  {tool.rhel_hint}")
                if tool.rhel_path_note:
                    hints.append("Add to ~/.bashrc:")
                    hints.append(f"  {tool.rhel_path_note}")
            elif tool.manual_url:
                hints.append(f"Download: {tool.manual_url}")
            else:
                hints.append("Install: RedHat/Fedora — see vendor documentation")
        else:
            if tool.manual_url:
                hints.append(f"Download: {tool.manual_url}")
            else:
                hints.append("Install: see vendor documentation for your distro")
    # Any platform: show manual URL if there is one and no other hints were set
    if not hints and tool.manual_url:
        hints.append(f"Download: {tool.manual_url}")
    return hints


def step_tools() -> None:
    """Check cloud CLIs and database clients."""
    _step("Cloud CLIs")
    for tool in _CLOUD_TOOLS:
        found = _find_binary(tool.binary, tool.brew_pkg)
        if found:
            _ok(f"{tool.label} — {_tool_version(found)}")
        else:
            _warn(f"{tool.label} — not found")
            for hint in _install_hints(tool):
                _info(hint)

    _step("Database clients")
    for tool in _DB_CLIENTS + _MANUAL_CLIENTS:
        found = _find_binary(tool.binary, tool.brew_pkg)
        if found:
            _ok(f"{tool.label} — {_tool_version(found)}")
        else:
            if IS_MACOS and not tool.brew_pkg and tool.manual_url:
                _warn(f"{tool.label} — not available via brew")
            elif IS_LINUX and not tool.debian_hint and not tool.rhel_hint and tool.manual_url:
                _warn(f"{tool.label} — not available via apt")
            else:
                _warn(f"{tool.label} — not found")
            for hint in _install_hints(tool):
                _info(hint)


# ── Step: Cloud auth checks ───────────────────────────────────────────────────

# (binary, check_cmd, json_field, login_cmd, label)
_AUTH_CHECKS: list[tuple[str, list[str], str, str, str]] = [
    (
        "az",
        ["az", "account", "show", "--query", "{name:name,id:id}", "-o", "json"],
        "name",
        "az login",
        "Azure",
    ),
    (
        "aws",
        ["aws", "sts", "get-caller-identity", "--output", "json"],
        "Account",
        "aws configure  (or set AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY)",
        "AWS",
    ),
    (
        "databricks",
        ["databricks", "auth", "describe", "--output", "json"],
        "user",
        "databricks configure  (or set DATABRICKS_HOST + DATABRICKS_TOKEN)",
        "Databricks",
    ),
    (
        "gcloud",
        ["gcloud", "config", "get-value", "account", "--quiet"],
        "",
        "gcloud auth login",
        "Google Cloud",
    ),
]


def step_auth() -> None:
    """Check cloud CLI authentication status."""
    _step("Cloud CLI authentication")
    for binary, cmd, json_field, login_cmd, label in _AUTH_CHECKS:
        if not shutil.which(binary):
            _warn(f"{label} — {binary} not installed")
            continue
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                _warn(f"{label} — not authenticated")
                _info(f"Run:  {login_cmd}")
                continue
            out = r.stdout.strip()
            if binary == "databricks":
                try:
                    data = json.loads(out or "{}")
                except json.JSONDecodeError:
                    _warn(f"{label} — auth check returned non-JSON output")
                    _info(f"Run:  {login_cmd}")
                    continue
                if str(data.get("status", "")).lower() != "success":
                    _warn(f"{label} — not authenticated")
                    _info(f"Run:  {login_cmd}")
                    continue
                _ok(f"{label} — authenticated")
                continue
            if json_field:
                try:
                    data = json.loads(out)
                    detail = data.get(json_field, out) if isinstance(data, dict) else out
                except Exception:
                    detail = out
            else:
                detail = out
            _ok(f"{label} — authenticated ({detail})")
        except subprocess.TimeoutExpired:
            _warn(f"{label} — auth check timed out (run: {login_cmd})")
        except Exception as exc:
            _warn(f"{label} — auth check failed: {exc}")


# ── Step: Shell aliases ───────────────────────────────────────────────────────


def step_aliases() -> None:
    """Print recommended shell aliases for the dual Lima VM setup."""
    _step("Recommended shell aliases")
    _info("Add these to ~/.zshrc (or ~/.bashrc):")
    print()
    if IS_APPLE_SILICON:
        print("  # Podman targeting the Lima QEMU VM")
        print(
            f"  alias podman-qemu='podman --connection {CONNECTION_LIMA_QEMU_PODMAN}'"
        )
        print()
        print("  # Convenience shortcuts")
        print("  alias fdb-qemu='FORGEDB_TARGET=lima-qemu-podman forgedb'")
    print()
    print("  # Cloud CLI login helpers")
    print("  alias az-login='az login'")
    print("  alias aws-login='aws configure'")
    print("  alias gcp-login='gcloud auth application-default login'")
    print("  alias dbx-login='databricks auth login'")


# ── Public runners ─────────────────────────────────────────────────────────────


def run_check() -> None:
    """Status-only report — no changes made."""
    print("\n\033[1mforgedb system check\033[0m  (read-only)")
    step_runtime()
    step_tools()
    step_auth()
    print()


def _print_verification_commands() -> None:
    """Print quick commands to verify VM and Podman connections."""
    print("\033[1m── Verification commands ──\033[0m")
    print()
    if IS_MACOS:
        print("  limactl list")
    else:
        print("  podman machine list")
    print("  podman system connection list")
    print()


def run_setup(show_verification_commands: bool = True) -> None:
    """Full setup — check and offer to install missing tools."""
    print("\n\033[1mforgedb system setup\033[0m")
    if IS_APPLE_SILICON:
        print("  Platform: macOS Apple Silicon (arm64)")
    elif IS_MACOS:
        print("  Platform: macOS Intel (x86_64)")
    elif IS_LINUX:
        fam = linux_family()
        fam_label = {"debian": "Debian/Ubuntu", "rhel": "RHEL/Fedora"}.get(fam, "Linux")
        print(f"  Platform: Linux {platform.machine()} ({fam_label})")
    _maybe_brew_bundle()
    step_runtime()
    step_tools()
    step_auth()
    print()
    print("\033[1m── Quick start ──\033[0m")
    print()
    print("  forgedb mysql podman setup")
    print("  forgedb postgres podman setup")
    print("  forgedb mysql azure setup")
    print("  forgedb mysql aws setup")
    print()
    if show_verification_commands:
        _print_verification_commands()


def _is_rootful_connection(connection_name: str) -> bool:
    """Return True when the named Podman connection uses the rootful socket URI."""
    r = _run(["podman", "system", "connection", "list", "--format", "json"])
    if r.returncode != 0:
        return False
    try:
        conns = json.loads(r.stdout or "[]")
    except json.JSONDecodeError:
        return False
    for c in conns:
        if str(c.get("Name", "")) != connection_name:
            continue
        uri = str(c.get("URI", ""))
        return "/run/podman/podman.sock" in uri and "/run/user/" not in uri
    return False


def setup_local_lima() -> None:
    """Create/refresh local Lima VZ Podman backend on macOS."""
    _step("Setup local Lima Podman backend")
    if not IS_MACOS:
        _info("Linux host detected. Default local backend is native Podman.")
        _info("Use: podman info")
        return

    if not _check_cmd("limactl"):
        _fail("limactl not found")
        _info("Install by running: brew bundle --file Brewfile")
        return
    if not _check_cmd("podman"):
        _fail("podman not found")
        _info("Install by running: brew bundle --file Brewfile")
        return

    instance_dir = Path.home() / ".lima" / CONNECTION_LIMA_ROSETTA2_PODMAN
    create = not instance_dir.exists()
    start_cmd = [
        "limactl",
        "start",
        "--yes",
        "--cpus",
        str(LIMA_ROSETTA2_CPUS),
        "--memory",
        str(LIMA_ROSETTA2_MEMORY_GIB),
    ]
    if create:
        start_cmd += [
            "--name",
            CONNECTION_LIMA_ROSETTA2_PODMAN,
            "--vm-type",
            "vz",
        ]
        if IS_APPLE_SILICON:
            start_cmd += ["--arch", "aarch64", "--rosetta"]
        start_cmd.append("template:podman-rootful")
        _info(
            f"Creating Lima VM with {LIMA_ROSETTA2_CPUS} CPUs and "
            f"{LIMA_ROSETTA2_MEMORY_GIB}GiB (half of host)."
        )
    else:
        start_cmd.append(CONNECTION_LIMA_ROSETTA2_PODMAN)
        _info(
            f"Resizing Lima VM to {LIMA_ROSETTA2_CPUS} CPUs and "
            f"{LIMA_ROSETTA2_MEMORY_GIB}GiB (half of host)."
        )
        _info(f"Stopping {CONNECTION_LIMA_ROSETTA2_PODMAN} to apply sizing ...")
        subprocess.run(
            ["limactl", "stop", CONNECTION_LIMA_ROSETTA2_PODMAN],
            check=False,
        )
    _info(f"Running: {' '.join(start_cmd)}")
    _info("This can take a few minutes on first run while Lima downloads images.")
    # Stream Lima output so long first-run setup does not look hung.
    started = subprocess.run(start_cmd)
    if started.returncode != 0:
        _fail("Unable to start Lima VZ VM")
        return
    _ok(f"Lima VM '{CONNECTION_LIMA_ROSETTA2_PODMAN}' ready")

    try:
        from forgedb.container import hosts

        host = hosts.resolve_host(mac_target=BACKEND_LIMA_ROSETTA2_PODMAN)
        conn = hosts.activate(host)
        conn.close()
    except Exception as exc:
        _fail(
            f"Unable to activate Podman connection {CONNECTION_LIMA_ROSETTA2_PODMAN!r}: {exc}"
        )
        _info(
            f"Validate manually: podman --connection {CONNECTION_LIMA_ROSETTA2_PODMAN} info"
        )
        return

    probe = _run(["podman", "--connection", CONNECTION_LIMA_ROSETTA2_PODMAN, "info"])
    if probe.returncode == 0:
        _ok(f"Podman connection '{CONNECTION_LIMA_ROSETTA2_PODMAN}' is healthy")
    else:
        _warn(
            f"Podman connection '{CONNECTION_LIMA_ROSETTA2_PODMAN}' is not responding yet"
        )
        _info(f"Try: podman --connection {CONNECTION_LIMA_ROSETTA2_PODMAN} info")
        _print_verification_commands()
        return

    if _is_rootful_connection(CONNECTION_LIMA_ROSETTA2_PODMAN):
        _ok(f"Podman connection '{CONNECTION_LIMA_ROSETTA2_PODMAN}' is rootful")
    else:
        _fail(f"Podman connection '{CONNECTION_LIMA_ROSETTA2_PODMAN}' is not rootful")
        _info(
            "Recreate it with template:podman-rootful, then run 'forgedb setup local-lima' again."
        )

    _print_verification_commands()


def reset_local_lima() -> None:
    """Delete and recreate the Lima Rosetta2 Podman VM from scratch."""
    if not IS_MACOS:
        _info("Linux host detected. No Lima VM to reset.")
        return
    if not _check_cmd("limactl"):
        _fail("limactl not found")
        _info("Install by running: brew bundle --file Brewfile")
        return
    _step("Reset local Lima Podman backend")
    _info(f"Deleting Lima VM {CONNECTION_LIMA_ROSETTA2_PODMAN!r} ...")
    subprocess.run(
        ["limactl", "delete", "--force", CONNECTION_LIMA_ROSETTA2_PODMAN],
        check=False,
    )
    setup_local_lima()


def save_images_local(target: str = "") -> None:
    """Save local Podman images into forgedb image cache."""
    from forgedb.container import hosts
    from forgedb.container.images import podman_cache_image
    from forgedb.container.runtime import get_connection, podman_bin
    from forgedb.core.paths import IMAGE_CACHE_DIR

    _step("Save local images to forgedb cache")

    from forgedb.container.runtime import default_target

    resolved_target = target.strip()
    if resolved_target:
        resolved_target = normalize_target(resolved_target)
    else:
        resolved_target = default_target()

    host = hosts.resolve_host(mac_target=resolved_target)
    conn = hosts.activate(host)
    conn_name = get_connection()
    cmd = [podman_bin()]
    if conn_name:
        cmd += ["--connection", conn_name]
    cmd += ["images", "--format", "json"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        _fail("Unable to list Podman images")
        detail = (r.stderr or r.stdout).strip()
        if detail:
            _info(detail.splitlines()[-1])
        conn.close()
        return

    try:
        images = json.loads(r.stdout or "[]")
    except json.JSONDecodeError:
        _fail("Unable to parse Podman image list output")
        conn.close()
        return

    saved_count = 0
    skipped_count = 0
    seen: set[str] = set()
    for img in images:
        refs: list[str] = []
        names = img.get("Names")
        if isinstance(names, list):
            refs.extend(str(n).strip() for n in names if str(n).strip())
        # Compatibility fallback for alternate formatter variants.
        repo = str(img.get("Repository", "")).strip()
        tag = str(img.get("Tag", "")).strip()
        if repo and repo != "<none>" and tag and tag != "<none>":
            refs.append(f"{repo}:{tag}")

        for image_ref in refs:
            if image_ref in seen:
                continue
            seen.add(image_ref)
            saved = podman_cache_image(image_ref, IMAGE_CACHE_DIR)
            if saved is None:
                skipped_count += 1
            else:
                saved_count += 1
                _ok(f"cached: {saved.name}")

    _ok(
        f"image cache sync complete: saved={saved_count}, already-cached-or-skipped={skipped_count}"
    )
    conn.close()

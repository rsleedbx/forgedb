"""Oracle Podman operator — all container-specific Oracle behavior."""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

from forgedb.providers.podman import EngineOperator, current_provision_ctx
from forgedb.container import podman_stream_ready

if TYPE_CHECKING:
    from forgedb.engines.base import EngineProfile


def _env(pw: str) -> dict[str, str]:
    # OCR image uses ORACLE_PWD; gvenzl uses ORACLE_PASSWORD.
    # Both vars are harmless when the wrong one is ignored.
    #
    # ENABLE_ARCHIVELOG=false: suppress DBCA's built-in ARCHIVELOG step.
    # When unset, the OCI Enterprise image passes an empty string to
    # `dbca -enableArchive ""` which triggers RMAN catalog steps that
    # fail with "[FATAL] Error while cataloging RMAN Backups" (RMAN
    # binary not in PATH for that script context) or OOM-kills DBCA
    # during "Creating Pluggable Databases".  forgedb's _post hook
    # (enable_archivelog_podman) enables ARCHIVELOG cleanly after DBCA
    # completes, so DBCA does not need to do it.
    return {"ORACLE_PASSWORD": pw, "ORACLE_PWD": pw, "ENABLE_ARCHIVELOG": "false"}


# Resource ulimits required by Oracle Enterprise/Standard OCI images.
# Source: https://github.com/oracle/docker-images/tree/main/OracleDatabase/SingleInstance
# Not needed for gvenzl images (which manage their own limits internally).
_OFFICIAL_ULIMIT_FLAGS = [
    "--ulimit", "nofile=1024:65536",
    "--ulimit", "nproc=2047:16384",
    "--ulimit", "stack=10485760:33554432",
    "--ulimit", "memlock=3221225472",
]


def _sga_mb(spec, sku) -> int:
    """SGA size in MB: 75% of container RAM × 75% (SGA share)."""
    mem_str = sku.get("memory", f"{spec.ram_gb}g")
    ram_mb = int(mem_str.rstrip("g")) * 1024
    return int(ram_mb * 0.75 * 0.75)


def _extra(spec, sku) -> list[str]:
    sga = _sga_mb(spec, sku)
    # --shm-size must cover the full SGA so Oracle's shmget() calls succeed
    # under memory pressure (e.g. other containers running concurrently).
    return [
        f"--shm-size={sga}m",
        "--cpus", str(sku["cpus"]), "--memory", sku["memory"],
    ]


def _extra_env(spec, sku) -> dict[str, str]:
    # AUTO_MEM_CALCULATION=true (default) lets Oracle grab all VM RAM for SGA,
    # which OOM-kills DBCA inside the container.  Explicit SGA/PGA values
    # prevent this.  Formula from azure_png_demo: 75% of T-shirt RAM split
    # 75/25 between SGA and PGA.  gvenzl images ignore these env vars harmlessly.
    # Read from sku['memory'] (e.g. "8g") so the local_min_ram_gb floor is
    # reflected rather than the raw spec.ram_gb T-shirt value.
    mem_str = sku.get("memory", f"{spec.ram_gb}g")
    ram_mb  = int(mem_str.rstrip("g")) * 1024
    sga_mb  = _sga_mb(spec, sku)
    pga_mb  = int(ram_mb * 0.75 * 0.25)   # ~19% of effective container RAM
    return {"INIT_SGA_SIZE": str(sga_mb), "INIT_PGA_SIZE": str(pga_mb)}


def _ready(container: str, host_port: int, admin_pw: str,
           profile: "EngineProfile") -> Callable[[], bool]:
    """Return a readiness callable that uses topology detection with positive confirmation.

    On first successful probe:
      1. Reads the stored pdb/cdb from secrets (written by _post on prior run).
      2. Falls back to probing all known CDB candidates then PDB services.
      3. Positively confirms via V$DATABASE.CDB — never guesses.
    Once topology is confirmed the callback only probes the known PDB service.
    """
    from forgedb.engines.oracle.topology import detect
    from forgedb.core import local_secrets as _lsec
    from forgedb.container.runtime import readiness_host

    _topo: list = []  # mutable cell — populated after first successful detect
    _pw_reset_done: list = []  # mutable flag — resetPassword called at most once
    _rhost = readiness_host()  # resolve once; avoids repeated import per check

    def _check() -> bool:
        # Guard against firing during a fresh DBCA install: the Oracle image
        # starts the instance early for DBCA to use, so can_connect() can
        # succeed while the database files are still being created.  The
        # "DATABASE IS READY TO USE!" banner is the image's own signal that
        # the DB is fully open.  Block all topology probing until it appears.
        from forgedb.container import podman_logs_contain

        # gvenzl images skip the password reset when the volume already has an
        # initialized database (e.g. from a prior failed run).  The container
        # prints a hint: "run the resetPassword command".  Execute it once so
        # the volume password matches admin_pw and can_connect() can proceed.
        if (not _pw_reset_done
                and podman_logs_contain(
                    container,
                    "database is already initialized. The password will be ignored")):
            from forgedb.container import podman_exec
            print(
                f"  [oracle] stale-init volume detected — running resetPassword "
                f"on '{container}'"
            )
            podman_exec(container, "resetPassword", admin_pw)
            _pw_reset_done.append(True)

        if not podman_logs_contain(container, "DATABASE IS READY TO USE!"):
            return False

        if _topo:
            from forgedb.engines.oracle.configure import can_connect
            topo = _topo[0]
            try:
                return can_connect(_rhost, host_port, "system", admin_pw,
                                   topo.pdb or topo.db_name)
            except Exception:
                return False

        # Read stored topology hints from the secrets JSON.
        # These are written by _post after the first successful provision.
        scope, iid = current_provision_ctx()
        stored = _lsec.get_volume_topology(
            scope, iid or container,
            container=container,
        )
        hint_pdb = stored.get("pdb", "")
        hint_cdb = stored.get("cdb", "")

        try:
            topo = detect(_rhost, host_port, admin_pw, admin_pw,
                          hint_pdb=hint_pdb, hint_cdb=hint_cdb)
            _topo.append(topo)
            svc = topo.pdb or topo.db_name
            tier = "non-CDB" if topo.non_cdb else f"PDB={topo.pdb} / CDB={topo.cdb}"
            print(f"  [oracle] topology confirmed: {tier}  ('{svc}' answered)")
            return True
        except Exception:
            return False

    return _check


def _post(container: str, host_port: int,
          admin_pw: str, profile: "EngineProfile") -> None:
    """Post-provision: confirm topology, enable ARCHIVELOG, persist topology to secrets."""
    from forgedb.engines.oracle.configure import enable_archivelog_podman
    from forgedb.engines.oracle.topology import detect
    from forgedb.core import local_secrets as _lsec

    scope, _iid = current_provision_ctx()
    iid = _iid or container
    stored = _lsec.get_volume_topology(scope, iid, container=container)

    # Positive topology detection — confirms pdb and cdb with V$DATABASE query.
    from forgedb.container.runtime import readiness_host
    topo = detect(readiness_host(), host_port, admin_pw, admin_pw,
                  hint_pdb=stored.get("pdb", ""), hint_cdb=stored.get("cdb", ""))
    tier = "non-CDB" if topo.non_cdb else f"PDB={topo.pdb} / CDB={topo.cdb}"
    print(f"==> Oracle topology: {tier}")

    # Enable ARCHIVELOG via TCP sys connection inside the container.
    enable_archivelog_podman(container, admin_pw, cdb_service=topo.cdb or topo.db_name)

    # Wait for the PDB to come back after ARCHIVELOG restart.
    print("==> Waiting for Oracle to accept connections after ARCHIVELOG restart ...")
    from forgedb.engines.oracle.configure import can_connect

    def _reconnect() -> bool:
        svc = topo.pdb or topo.db_name
        try:
            return can_connect(readiness_host(), host_port, "system", admin_pw, svc)
        except Exception:
            return False

    podman_stream_ready(
        container, _reconnect,
        label=f"Oracle {topo.pdb or topo.db_name} reconnect localhost:{host_port}",
        timeout=120, interval=5,
    )

    # Persist confirmed topology into the existing secrets JSON.
    # This is the single source of truth for PDB/CDB on volume reuse.
    _lsec.set_volume_topology(
        scope, iid,
        container=container,
        pdb=topo.pdb, cdb=topo.cdb,
        catalog=topo.pdb or topo.db_name,
        admin_user="system",
        non_cdb=topo.non_cdb,
    )
    print(f"  [oracle] topology written to secrets ({topo.pdb or topo.db_name})")


def _configure(profile, scope, host, host_port, admin_pw, pdb, instance_id, container,
               platform="local", **kw):
    _, _ctx_iid = current_provision_ctx()
    iid = instance_id or _ctx_iid or container
    if not pdb:
        from forgedb.core import local_secrets as _lsec
        stored = _lsec.get_volume_topology(scope, iid, container=container)
        if stored.get("pdb"):
            pdb = stored["pdb"]
        else:
            from forgedb.engines.oracle.topology import detect
            topo = detect(host, host_port, admin_pw, admin_pw,
                          hint_pdb=stored.get("pdb", ""),
                          hint_cdb=stored.get("cdb", ""))
            pdb = topo.pdb or topo.db_name
    return profile.configure(
        scope, host, host_port, "system", admin_pw, pdb,
        iid, "local", "local", host, platform=platform,
        _credential_policy=kw.get("_credential_policy"),
    )


def _pre_ready(scope: str, container: str, ver) -> None:
    """Seed pdb/cdb topology hints from the YAML spec before the readiness loop.

    Reads pdb_name and cdb_name from the resolved VersionSpec (engines.yaml
    specs section) and writes them into the existing secrets JSON when no
    topology has been stored yet.  This avoids a live V$DATABASE probe on the
    very first readiness poll for all known Oracle images.

    Only writes when the secrets entry has no pdb yet (new volume or bootstrap
    blob) so that confirmed values written by _post take precedence on warm
    restarts.
    """
    from forgedb.core import local_secrets as _lsec
    _, _ctx_iid = current_provision_ctx()
    iid = _ctx_iid or container
    stored = _lsec.get_volume_topology(scope, iid, container=container)
    if ver.pdb_name and stored.get("pdb") != ver.pdb_name:
        _lsec.set_volume_topology(
            scope, iid,
            container=container,
            pdb=ver.pdb_name, cdb=ver.cdb_name, catalog=ver.pdb_name,
        )


def _pre_stop(container: str) -> None:
    """Enterprise cold-snapshot shutdown before podman_stop or volume export.

    Mirrors the NetApp / Dell EMC SRDF best practice for crash-consistent
    volume snapshots:
      1. CHECKPOINT  — flush all dirty buffer-cache blocks to disk
      2. SWITCH LOGFILE — archive the current online redo log so the volume
                          contains a complete log stream (no recovery on remount)
      3. SHUTDOWN IMMEDIATE — roll back open txns, close all files, dismount
      4. Process poll — wait until ora_pmon disappears; only then is the
                        volume guaranteed to be quiesced and safe to export

    Without CHECKPOINT + SWITCH LOGFILE the volume can contain dirty blocks
    that need crash-recovery on the next open.  For the oracle Enterprise 19c
    container this manifests as startDB.sh failing "ALTER PLUGGABLE DATABASE
    ... SAVE STATE: ORA-01109 database not open" → "DATABASE SETUP WAS NOT
    SUCCESSFUL" on the very next container restart.

    Uses a temp-file pattern rather than stdin because the Docker SDK exec_run
    does not support piping data into the process via stdin.  We write the SQL
    to /tmp/forgedb_shutdown.sql inside the container then invoke sqlplus with
    the @file syntax.
    """
    import time
    from forgedb.container.exec import podman_exec
    from forgedb.core import local_secrets as _lsec

    # Read the stored CDB name (= ORACLE_SID) from secrets written by _post.
    # OCI Enterprise images (21c-ee, 23c) do not export ORACLE_SID to child
    # processes, so dynamic in-container detection fails with ORA-12162.
    # Using the confirmed topology from secrets is both faster and reliable.
    scope, iid = current_provision_ctx()
    iid = iid or container
    stored_topo = _lsec.get_volume_topology(scope, iid, container=container)
    known_sid = stored_topo.get("cdb", "")

    print(f"  [oracle] CHECKPOINT + SWITCH LOGFILE + SHUTDOWN IMMEDIATE — stopping '{container}'")
    sql = (
        "ALTER SYSTEM CHECKPOINT;\n"
        "ALTER SYSTEM SWITCH LOGFILE;\n"
        "SHUTDOWN IMMEDIATE;\n"
        "EXIT;\n"
    )
    # exec_run does not inherit the container's environment, so ORACLE_SID /
    # ORACLE_HOME are unset → ORA-12162 "TNS:net service name not specified".
    # Strategy:
    #   1. Read ORACLE_SID from PID 1's environment (/proc/1/environ) — works
    #      for all OCI Enterprise images where runOracle.sh sets it in the init
    #      process but ~/.bash_profile may differ per image.
    #   2. Fall back to sourcing ~/.bash_profile (covers gvenzl XE/Free where
    #      the profile reliably sets ORACLE_SID=XE / ORACLE_SID=FREE).
    # Single-quote the SQL inline to avoid a separate write exec call.
    sql_oneliner = sql.replace("'", r"'\''")  # escape single quotes for bash
    # Pre-seed SID from stored topology (written by _post after provisioning).
    # OCI Enterprise images (21c-ee, 23c) do not export ORACLE_SID to child
    # processes started via `podman exec`, so all dynamic in-container detection
    # steps fail and sqlplus exits with ORA-12162.  Injecting the known CDB name
    # up-front bypasses all detection — the SID fallback steps below are guarded
    # with [ -z "$SID" ] so they only run when the seed is absent (e.g. local
    # gvenzl images where _post has not yet written secrets on first provision).
    seed_sid = f"SID={known_sid}; " if known_sid else ""
    # Read ORACLE_SID and ORACLE_HOME from PID 1's environment first.
    # OCI Enterprise images (19c/21c/23c) set both vars in the entrypoint but
    # NOT in ~/.bash_profile, so sourcing the profile after setting ORACLE_SID
    # would reset it to empty and cause ORA-12162.  Using bash -c (not -l) also
    # prevents the login-shell from sourcing the profile at startup.
    cmd = (
        # Inject pre-seeded SID (may be empty string for unseen containers).
        seed_sid
        # Step 1: Find the ora_pmon process.
        # pgrep -f searches /proc/<pid>/cmdline; Oracle 21c+ Enterprise background
        # processes set their name via prctl(PR_SET_NAME) only, leaving cmdline
        # empty — so pgrep -f finds nothing.  Fall back to scanning /proc/*/comm
        # directly, which always contains the kernel-visible process name.
        + "PMON_PID=$(pgrep -f ora_pmon 2>/dev/null | head -1);"
        " [ -z \"$PMON_PID\" ]"
        " && PMON_PID=$(grep -l '^ora_pmon' /proc/[0-9]*/comm 2>/dev/null"
        " | head -1 | grep -oE '[0-9]+');"
        # Step 2: /etc/oratab — FIRST and most reliable source when SID is known.
        # dbca writes this on all OCI Enterprise containers (19c/21c/23c).
        # Must run BEFORE reading pmon environ: OCI EE images may export
        # ORACLE_HOME=/opt/oracle (ORACLE_BASE, not the actual dbhome) into
        # pmon's environment, which would poison OH and cause ORA-12162.
        " [ -n \"$SID\" ]"
        " && OH=$(grep \"^${SID}:\" /etc/oratab 2>/dev/null | head -1 | cut -d: -f2);"
        # Step 2b: Extract ORACLE_HOME and SID from pmon's environment (fallback).
        # OH is now guarded: only fills in if oratab didn't produce a value.
        # SID extraction is guarded: if pre-seeded above, skip to avoid
        # overwriting a valid value with an empty string (OCI Enterprise images
        # do not export ORACLE_SID to pmon's environment).
        " if [ -n \"$PMON_PID\" ];"
        " then [ -z \"$OH\" ] && OH=$(cat /proc/${PMON_PID}/environ 2>/dev/null | tr '\\0' '\\n' | grep ^ORACLE_HOME= | cut -d= -f2);"
        "   [ -z \"$SID\" ] && SID=$(cat /proc/${PMON_PID}/environ 2>/dev/null | tr '\\0' '\\n' | grep ^ORACLE_SID= | cut -d= -f2);"
        # Try cmdline: no 15-char truncation vs /proc/<pid>/comm.
        "   [ -z \"$SID\" ] && SID=$(cat /proc/${PMON_PID}/cmdline 2>/dev/null | tr '\\0' '\\n' | head -1 | sed 's/^ora_pmon_//');"
        # exe-symlink fallback: /proc/<pmon>/exe -> $ORACLE_HOME/bin/oracle.
        # OCI Enterprise images run a per-SID copy named oracleORCLCDB (not just
        # oracle), so the pattern must match any suffix after /bin/oracle.
        "   [ -z \"$OH\" ] && OH=$(readlink /proc/${PMON_PID}/exe 2>/dev/null | sed 's|/bin/oracle[^/]*$||');"
        " fi;"
        # After pmon, try oratab again in case SID was just discovered above
        # (pmon cmdline/environ) but not pre-seeded.
        " [ -z \"$OH\" ] && [ -n \"$SID\" ]"
        " && OH=$(grep \"^${SID}:\" /etc/oratab 2>/dev/null | head -1 | cut -d: -f2);"
        # Step 3: /proc/1/environ fallback (gvenzl and some OCI variants).
        " if [ -z \"$SID\" ] || [ -z \"$OH\" ];"
        " then SID2=$(cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | grep ^ORACLE_SID= | cut -d= -f2);"
        "   OH2=$(cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | grep ^ORACLE_HOME= | cut -d= -f2);"
        "   [ -z \"$SID\" ] && SID=$SID2; [ -z \"$OH\" ] && OH=$OH2; fi;"
        # Step 4: ~/.bash_profile fallback (gvenzl XE/Free images).
        " if [ -z \"$SID\" ] || [ -z \"$OH\" ];"
        " then source /home/oracle/.bash_profile 2>/dev/null || true;"
        "   [ -z \"$SID\" ] && SID=$ORACLE_SID; [ -z \"$OH\" ] && OH=$ORACLE_HOME; fi;"
        # Step 5: Derive SID from spfile in $ORACLE_HOME/dbs (standard layout).
        " if [ -z \"$SID\" ] && [ -n \"$OH\" ];"
        " then SID=$(ls \"${OH}/dbs/spfile\"*.ora 2>/dev/null | head -1"
        "   | sed 's|.*/spfile||;s|\\.ora$||');"
        "   [ -z \"$SID\" ] && SID=$(ls \"${OH}/dbs/lk\"* 2>/dev/null"
        "   | head -1 | sed 's|.*/lk||'); fi;"
        # Step 5b: Broad spfile search — OCI Enterprise 21c puts the spfile in
        # /opt/oracle/dbs/ (ORACLE_BASE/dbs), not ORACLE_HOME/dbs.  Also covers
        # any product/*/dbhome*/dbs layout so no image version is hardcoded.
        " if [ -z \"$SID\" ];"
        " then SID=$(ls /opt/oracle/dbs/spfile*.ora"
        "   /opt/oracle/product/*/dbhome*/dbs/spfile*.ora 2>/dev/null | head -1"
        "   | sed 's|.*/spfile||;s|\\.ora$||');"
        "   [ -z \"$SID\" ] && SID=$(ls /opt/oracle/dbs/lk*"
        "   /opt/oracle/product/*/dbhome*/dbs/lk* 2>/dev/null | head -1"
        "   | sed 's|.*/lk||'); fi;"
        # Step 5c: If OH still empty after broad search, derive it from the spfile path.
        " if [ -z \"$OH\" ] && [ -n \"$SID\" ];"
        " then OH=$(ls /opt/oracle/dbs/spfile${SID}.ora"
        "   /opt/oracle/product/*/dbhome*/dbs/spfile${SID}.ora 2>/dev/null"
        "   | head -1 | sed \"s|/dbs/spfile${SID}.ora$||\"); fi;"
        " export ORACLE_SID=$SID ORACLE_HOME=$OH;"
        " export LD_LIBRARY_PATH=${ORACLE_HOME}/lib:${LD_LIBRARY_PATH:-};"
        " export PATH=${ORACLE_HOME}/bin:${PATH};"
        f" printf '%s' '{sql_oneliner}' > /tmp/forgedb_shutdown.sql"
        " && sqlplus -S / as sysdba @/tmp/forgedb_shutdown.sql"
    )
    output = podman_exec(
        container,
        "bash", "-c", cmd,
        user="oracle", stderr=True, check=False,
    )
    print(output)
    if "ORACLE instance shut down" not in output:
        print(f"  [oracle] [warn] '{container}': clean shutdown not confirmed — see output above")

    # Wait for ora_pmon to disappear: that is the definitive signal that all
    # oracle background processes have flushed writes and released file locks.
    # OCI Enterprise images terminate their entrypoint when the DB shuts down,
    # so the container itself exits — a now-stopped container immediately after
    # "ORACLE instance shut down" is the cleanest possible state. Guard the loop
    # against this: exec'ing pgrep into a stopped container otherwise raises a
    # 500 APIError ("can only create exec sessions on running containers").
    from forgedb.container.client import container_state

    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if container_state(container) != "running":
            print(f"  [oracle] '{container}': container exited after shutdown — volume is clean")
            return
        rc_out = podman_exec(
            container, "pgrep", "-f", "ora_pmon",
            stderr=True, check=False,
        )
        if not rc_out.strip():
            print(f"  [oracle] '{container}': all background processes stopped — volume is clean")
            return
        time.sleep(3)
    print(f"  [oracle] [warn] '{container}': processes still visible after 60 s — proceeding anyway")


def _remove_create_lck(vol: str) -> None:
    """Delete stale *.create_lck files from the oracle volume via alpine."""
    import subprocess
    from forgedb.container.client import cli_base
    from forgedb.container.runtime import get_connection
    cmd = cli_base(get_connection()) + [
        "run", "--rm", f"-v{vol}:/data",
        "alpine:latest", "sh", "-c",
        "find /data -maxdepth 1 -name '*.create_lck' -delete",
    ]
    subprocess.run(cmd, capture_output=True, timeout=20)


def _spfile_in_volume(vol: str) -> bool:
    """Return True if any spfile*.ora exists under dbconfig/ in the Oracle volume.

    Mounts the volume via alpine to avoid SELinux category mismatch issues
    (an oracle-user exec inside the crashed container can't read the file).
    """
    import subprocess
    from forgedb.container.client import cli_base
    from forgedb.container.runtime import get_connection
    cmd = cli_base(get_connection()) + [
        "run", "--rm", f"-v{vol}:/data",
        "alpine:latest", "sh", "-c",
        "find /data/dbconfig -name 'spfile*.ora' 2>/dev/null | head -1",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return bool(r.stdout.strip())
    except Exception:
        return False


def _sync_vm_clock() -> None:
    """Sync the Podman Machine VM clock before starting Oracle.

    On QEMU-backed Podman Machine the VM system clock pauses when the host
    suspends; on resume the clock jumps forward by the sleep duration.
    Oracle 23ai PMON detects this forward jump and terminates the instance
    with ORA-12752. Running `hwclock -s` inside the VM re-syncs the kernel
    clock from the RTC, which the hypervisor updates correctly on resume.

    Silently skips on non-Podman-Machine runtimes (Lima, Docker Desktop, CI).
    """
    import subprocess

    from forgedb.container.runtime import podman_bin
    try:
        r = subprocess.run(
            [podman_bin(), "machine", "ssh", "--", "sudo", "hwclock", "-s"],
            capture_output=True, timeout=15,
        )
        if r.returncode == 0:
            print("  [oracle] VM clock synced (hwclock -s)")
        else:
            stderr = r.stderr.decode(errors="replace").strip()
            print(f"  [oracle] [warn] VM clock sync skipped (rc={r.returncode}): {stderr}")
    except Exception as exc:
        print(f"  [oracle] [warn] VM clock sync skipped: {exc}")


def _exit(container: str, vol: str) -> bool:
    """Handle abnormal oracle container exits; return True to wipe the volume.

    LRM-00109 has two distinct causes:
      - SELinux MCS category mismatch after container restart: the spfile
        exists in the volume but cannot be read by the new container's
        processes because the prior container wrote it with different MCS
        categories.  The :Z volume flag fixes this on the next podman run;
        do NOT wipe the volume.
      - Real Oracle home path change or partial DBCA (no spfile): wipe the
        volume so the next run does a clean DBCA.

    DATABASE SETUP WAS NOT SUCCESSFUL: Enterprise DBCA failed, usually because
    a stale .ORCLCDB.create_lck was left by a previous interrupted run.  When
    spfile exists, remove the lock only; when spfile is absent, wipe partial
    init data.
    """
    from forgedb.container import podman_logs_contain

    has_spfile = _spfile_in_volume(vol)
    lrm = podman_logs_contain(container, "LRM-00109")
    dbca_fail = podman_logs_contain(container, "DATABASE SETUP WAS NOT SUCCESSFUL")
    param_fail = podman_logs_contain(container, "ORA-01078")

    if not (lrm or dbca_fail or param_fail):
        return False

    if has_spfile:
        if lrm:
            print(
                f"    LRM-00109 but spfile found in volume '{vol}' — "
                f"SELinux MCS mismatch (not an Oracle home change); keeping volume."
            )
            return False
        if dbca_fail:
            print(
                f"    Oracle Enterprise DBCA failed — removing stale create_lck "
                f"from '{vol}' so next start uses the existing database"
            )
            _remove_create_lck(vol)
        return False

    print(
        f"    Oracle init failed with no spfile in volume '{vol}' — "
        f"wiping partial data for clean DBCA restart"
    )
    return True


def _image_source(use_gvenzl: bool) -> str:
    return "gvenzl" if use_gvenzl else "oci"


def _auth_flags(use_gvenzl: bool) -> list[str]:
    if use_gvenzl:
        return []
    from forgedb.container import host_authfile_flags
    return host_authfile_flags() + _OFFICIAL_ULIMIT_FLAGS


OPERATOR = EngineOperator(
    env_builder=_env,
    volume_path="/opt/oracle/oradata",
    configure_fn=_configure,
    db_arg_key="pdb",
    default_db="",
    extra_flags=_extra,
    extra_env=_extra_env,
    image_source=_image_source,
    auth_flags=_auth_flags,
    readiness=_ready,
    pre_ready=_pre_ready,
    post_provision=_post,
    exit_handler=_exit,
    pre_stop=_pre_stop,
    pre_start=_sync_vm_clock,
    # Remove stale .create_lck from a restored snapshot before the container
    # boots.  Oracle Enterprise sets this file as a heartbeat during normal
    # operation; if it survives a volume export/import it causes
    # "DATABASE SETUP WAS NOT SUCCESSFUL" on the next start.
    post_volume_import=_remove_create_lck,
    # Early-exit patterns: DBCA failures are non-recoverable; bail immediately
    # rather than burning the full ready_timeout (20 min on fresh 19c init).
    fail_logs=[
        "DATABASE SETUP WAS NOT SUCCESSFUL",
        "LRM-00109",   # spfile/init.ora not found → wrong Oracle home
        "ORA-01078",   # failure in processing system parameters
    ],
    # ORA-12752: PMON detected a clock-drift > 1 s inside the Podman Machine VM
    # and terminated the instance.  The data files are intact; a clean restart
    # recovers automatically.  One automatic retry is sufficient in practice.
    retry_patterns=["ORA-12752"],
    configure_kwargs={"platform": "local"},
)

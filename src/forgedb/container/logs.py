"""
Container log streaming + readiness wait.

podman_stream_ready opens a live `logs(follow=True)` stream to the terminal
while polling ready_fn() in the main thread. The first check is performed
*before* opening the stream so an already-running container returns
immediately without printing any logs.

Every stream session is also saved as a timestamped gzip file under
$FORGEDB_HOME/container-logs/{container}--{iso_timestamp}.log.gz for
historical analysis.
"""

from __future__ import annotations

import gzip
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as _FuturesTimeout
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional, Union, cast

from forgedb.container.client import client, container_state, streaming_client
from forgedb.container.runtime import get_connection

# UTC timestamp patterns found in database container logs:
#
#   ISO 8601 T+Z or +00:00 — MySQL mysqld, Oracle, Informix [bracket form], any ISO UTC
#     2026-06-01T17:46:02.311837Z
#     [2026-05-28T14:40:13Z]          ← brackets not in the match; preserved as-is
#     2026-06-01T17:46:02.311+00:00
#
_ISO_T_UTC_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?:Z|\+00:00)"
)

#   PostgreSQL log format — space separator, ' UTC' suffix
#     2026-06-01 17:46:02.311 UTC
#
_PG_UTC_RE = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?) UTC\b")

#   DB2 native timestamp — dash/dot separators, +000 UTC offset
#     2026-05-15-16.37.51.791355+000
#
_DB2_UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d+\+000\b")


def _localize_ts(line: str) -> str:
    """Replace UTC timestamps in container log lines with the local timezone.

    Handles:
    - ISO 8601 T + Z or +00:00: MySQL mysqld, Oracle, Informix [bracketed], MongoDB UTC
    - PostgreSQL space-separated ' UTC' suffix
    - DB2 dash-dot native format with +000 offset
    """

    def _sub_iso_t(m: "re.Match[str]") -> str:
        try:
            dt = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc)
            return dt.astimezone().isoformat(sep="T", timespec="auto")
        except Exception:
            return m.group(0)

    def _sub_pg(m: "re.Match[str]") -> str:
        try:
            dt = datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc)
            return dt.astimezone().isoformat(sep=" ", timespec="auto")
        except Exception:
            return m.group(0)

    def _sub_db2(m: "re.Match[str]") -> str:
        # Parse 2026-05-15-16.37.51.791355+000 → datetime
        try:
            s = m.group(0)
            plus = s.index("+")
            ts = f"{s[0:4]}-{s[5:7]}-{s[8:10]}T{s[11:13]}:{s[14:16]}:{s[17:19]}.{s[20:plus]}"
            dt = datetime.fromisoformat(ts).replace(tzinfo=timezone.utc)
            return dt.astimezone().isoformat(sep=" ", timespec="auto")
        except Exception:
            return m.group(0)

    line = _ISO_T_UTC_RE.sub(_sub_iso_t, line)
    line = _PG_UTC_RE.sub(_sub_pg, line)
    line = _DB2_UTC_RE.sub(_sub_db2, line)
    return line


def podman_print_logs(
    container: str,
    *,
    tail: int = 100,
    follow: bool = False,
) -> None:
    """Print container logs to stdout (tail or follow)."""
    import docker

    try:
        c = client(get_connection()).containers.get(container)
    except docker.errors.NotFound:
        raise SystemExit(
            f"Container {container!r} not found on the active Podman connection.\n"
            "  List containers: forgedb list-running"
        ) from None
    except docker.errors.DockerException as exc:
        raise SystemExit(f"Could not fetch logs for {container!r}: {exc}") from None

    if follow:
        try:
            gen = c.logs(
                stdout=True,
                stderr=True,
                stream=True,
                follow=True,
                tail=tail,
            )
            buf = ""
            for chunk in gen:
                text = (
                    chunk.decode(errors="replace")
                    if isinstance(chunk, bytes)
                    else str(chunk)
                )
                buf += text
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    print(_localize_ts(line))
            if buf:
                print(_localize_ts(buf))
        except KeyboardInterrupt:
            pass
        return

    raw = c.logs(stdout=True, stderr=True, stream=False, tail=tail)
    text = raw.decode(errors="replace") if isinstance(raw, bytes) else str(raw)
    for line in text.splitlines():
        print(_localize_ts(line))


def _tail_logs(container: str, n: int = 40) -> str:
    """Return the last n lines of a container's logs (best-effort, no exceptions)."""
    import docker

    try:
        raw = (
            client(get_connection())
            .containers.get(container)
            .logs(
                stdout=True,
                stderr=True,
                stream=False,
                tail=n,
            )
        )
        text = raw.decode(errors="replace") if isinstance(raw, bytes) else str(raw)
        return text.rstrip()
    except (docker.errors.NotFound, docker.errors.DockerException):
        return ""


def scan_archived_logs(
    container: str,
    patterns: list[Union[str, "re.Pattern[str]"]],
) -> dict[str, list[str]]:
    """Scan all archived .log.gz files for a container and return matched patterns.

    Returns a dict mapping each pattern string/repr to a list of archive filenames
    where that pattern was found.  Useful for validating fail_logs / ready_log
    patterns against real captured startup logs without re-running containers.

    Example::

        results = scan_archived_logs("robert-lee-ora-native-812", [
            "DATABASE IS READY TO USE!",
            "DATABASE SETUP WAS NOT SUCCESSFUL",
            "LRM-00109",
        ])
        # {'DATABASE IS READY TO USE!': ['...20260514T...log.gz'],
        #  'DATABASE SETUP WAS NOT SUCCESSFUL': [],
        #  'LRM-00109': ['...20260514T...log.gz']}
    """
    try:
        from forgedb.core.paths import CONTAINER_LOGS_DIR
    except Exception:
        return {str(p): [] for p in patterns}

    results: dict[str, list[str]] = {str(p): [] for p in patterns}
    archives = sorted(CONTAINER_LOGS_DIR.glob(f"{container}--*.log.gz"))
    for gz_path in archives:
        try:
            with gzip.open(gz_path, "rb") as fh:
                text = fh.read().decode(errors="replace")
        except Exception:
            continue
        for pat in patterns:
            key = str(pat)
            if isinstance(pat, str):
                if pat in text:
                    results[key].append(gz_path.name)
            else:
                if pat.search(text):
                    results[key].append(gz_path.name)
    return results


def get_container_start_time(name: str) -> Optional[datetime]:
    """Return the UTC datetime when the container last started, or None on error."""

    try:
        c = client(get_connection()).containers.get(name)
        raw = c.attrs.get("State", {}).get("StartedAt", "")
        # Docker returns RFC3339 nano: "2026-05-15T08:25:00.123456789Z"
        # Truncate sub-microsecond precision to satisfy fromisoformat on Python < 3.11.
        raw_trimmed = re.sub(r"(\.\d{6})\d*Z$", r"\1+00:00", raw)
        if not raw_trimmed.endswith("+00:00"):
            raw_trimmed = raw_trimmed.rstrip("Z") + "+00:00"
        return datetime.fromisoformat(raw_trimmed)
    except Exception:
        return None


def podman_logs_contain(
    name: str,
    pattern: Union[str, "re.Pattern[str]"],
    since: Optional[datetime] = None,
) -> bool:
    """Return True if the container's logs contain pattern (substring or regex).

    since   — if provided, only logs after this UTC datetime are checked.
              Use ``get_container_start_time(name)`` to scope to the current run
              and avoid matching stale lines from a previous run of the same
              container (Podman accumulates logs across stop/start cycles).
    """
    import docker

    try:
        kwargs: dict = {"stdout": True, "stderr": True, "stream": False}
        if since is not None:
            kwargs["since"] = since
        raw = client(get_connection()).containers.get(name).logs(**kwargs)
        text = raw.decode(errors="replace") if isinstance(raw, bytes) else str(raw)
    except (docker.errors.NotFound, docker.errors.DockerException):
        return False
    if isinstance(pattern, str):
        return pattern in text
    return bool(pattern.search(text))


def podman_wait_for_log(
    container: str,
    pattern: Union[str, "re.Pattern[str]"],
    label: str,
    timeout: int = 240,
    interval: int = 5,
    fn_timeout: Optional[int] = None,
    progress_interval: int = 0,
    since_container_start: bool = False,
) -> None:
    """Wait for a log message/pattern to appear in a container's logs.

    since_container_start   — when True, only log lines emitted *after* the
        container's most recent start time are checked.  This prevents a false
        positive match against a line from a previous run of the same container
        (Podman appends to the same log across stop/start cycles).
    """
    since: Optional[datetime] = None
    if since_container_start:
        since = get_container_start_time(container)

    def _ready() -> bool:
        return podman_logs_contain(container, pattern, since=since)

    podman_stream_ready(
        container,
        _ready,
        label=label,
        timeout=timeout,
        interval=interval,
        fn_timeout=fn_timeout,
        progress_interval=progress_interval,
    )


def podman_stream_ready(
    container: str,
    ready_fn: Callable[[], bool],
    label: str,
    timeout: int = 240,
    interval: int = 5,
    fn_timeout: Optional[int] = None,
    progress_interval: int = 0,
    fail_patterns: Optional[list[str]] = None,
) -> None:
    """Stream container logs live while polling ready_fn().

    fn_timeout      - max seconds for a single ready_fn() call.
    progress_interval - print elapsed/remaining every N seconds (0 = disabled).
    fail_patterns   - substrings that, when found in the container log, trigger
                      an immediate SystemExit rather than waiting for timeout.
                      Checked on every poll cycle, before the timeout check.
    """

    def _check_ready() -> bool:
        if fn_timeout is None:
            try:
                return ready_fn()
            except Exception:
                return False
        # Use a fresh executor on every call.  A shared max_workers=1 pool
        # accumulates queued tasks when the previous ready_fn() blocks (e.g.
        # pymysql.connect() with no connect_timeout): new submissions never
        # actually run while the hung thread holds the sole worker.  A fresh
        # executor gives each check its own thread; the old (possibly hung)
        # executor is abandoned with wait=False and its daemon thread is
        # collected at process exit.
        executor = ThreadPoolExecutor(max_workers=1)
        fut = executor.submit(ready_fn)
        try:
            return fut.result(timeout=fn_timeout)
        except (_FuturesTimeout, Exception):
            return False
        finally:
            executor.shutdown(wait=False)

    log_gen: Optional[Iterable[bytes]] = None
    _stop = threading.Event()

    # Open a per-start gzip log file alongside stdout
    gz_file: Optional[gzip.GzipFile] = None
    log_path: Optional[Path] = None
    try:
        from forgedb.core.paths import CONTAINER_LOGS_DIR

        CONTAINER_LOGS_DIR.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        log_path = CONTAINER_LOGS_DIR / f"{container}--{ts}.log.gz"
        gz_file = gzip.open(log_path, "wb")
    except Exception:
        gz_file = None
        log_path = None

    # Open the log stream in a background thread with a bounded deadline.
    #
    # Two competing failure modes exist for the streaming Docker API call:
    #   - timeout=600 (cached client): fails with ReadTimeout if the container
    #     is silent for >600 s (e.g. Spark downloading JARs via wget -q).
    #   - timeout=None (streaming client): hangs forever if the Podman API is
    #     slow to respond (e.g. a loaded VM with many containers).
    #
    # Solution: streaming_client uses timeout=None so iteration never times out,
    # but we open the stream inside a daemon thread and join with a 120 s wall-
    # clock limit.  If the API hasn't responded in 120 s we fall back to polling
    # only — the container will still be marked ready once ready_fn() returns
    # True; we just won't have a live log feed.
    _LOG_OPEN_TIMEOUT = 120  # seconds to wait for the initial API response

    _log_gen_box: list[object] = []
    _log_err_box: list[BaseException] = []

    def _open_stream() -> None:
        try:
            stream_cli = streaming_client(get_connection())
            cobj = stream_cli.containers.get(container)
            _log_gen_box.append(
                cobj.logs(stdout=True, stderr=True, stream=True, follow=True)
            )
        except BaseException as exc:  # noqa: BLE001
            _log_err_box.append(exc)

    _open_thread = threading.Thread(target=_open_stream, daemon=True)
    _open_thread.start()
    _open_thread.join(timeout=_LOG_OPEN_TIMEOUT)

    if _open_thread.is_alive():
        print(
            f"    [warn] Log stream API timed out for {container!r} after "
            f"{_LOG_OPEN_TIMEOUT}s — readiness poll only (no live logs)"
        )
    elif _log_err_box:
        exc = _log_err_box[0]
        print(f"    [warn] Could not open log stream for {container!r}: {exc}")
    else:
        log_gen = cast("Iterable[bytes]", _log_gen_box[0]) if _log_gen_box else None
        if log_gen is not None:
            msg = f"    Streaming logs (Docker API) for container: {container}"
            if log_path:
                msg += f"  [saving → {log_path.name}]"
            print(msg)

    def _stream_logs() -> None:
        if log_gen is None:
            return
        buf = b""
        try:
            for chunk in log_gen:
                if _stop.is_set():
                    break
                if gz_file is not None:
                    try:
                        gz_file.write(chunk)
                    except Exception:
                        pass
                buf += chunk
                # Flush complete lines with timestamp conversion; hold partial last line.
                while b"\n" in buf:
                    line_bytes, buf = buf.split(b"\n", 1)
                    line = line_bytes.decode(errors="replace")
                    line = _localize_ts(line)
                    sys.stdout.buffer.write((line + "\n").encode(errors="replace"))
                    sys.stdout.buffer.flush()
            if buf:
                line = _localize_ts(buf.decode(errors="replace"))
                sys.stdout.buffer.write((line + "\n").encode(errors="replace"))
                sys.stdout.buffer.flush()
        except Exception:
            pass

    log_thread = threading.Thread(target=_stream_logs, daemon=True)
    log_thread.start()

    if _check_ready():
        _stop.set()
        log_thread.join(timeout=2)
        return

    t0 = time.monotonic()
    try:
        while True:
            time.sleep(interval)
            elapsed = int(time.monotonic() - t0)

            if _check_ready():
                _stop.set()
                log_thread.join(timeout=2)
                return

            # Fast-fail: if the container has exited during the readiness wait,
            # don't burn the rest of the timeout — the engine is dead and won't
            # come back. Surface the last log lines so the cause is visible.
            state = container_state(container)
            if state == "exited":
                tail = _tail_logs(container, n=40)
                tail_block = (
                    f"\n  --- last logs ---\n{tail}\n  --- end logs ---" if tail else ""
                )
                msg = (
                    f"[ERROR] {label}: container '{container}' exited during "
                    f"readiness wait ({elapsed}s elapsed). The image failed to start.\n"
                    f"  Inspect with: podman logs {container}{tail_block}"
                )
                print(msg, file=sys.stderr, flush=True)
                raise SystemExit(2)  # rc=2: container crashed / exited

            # Fast-fail: engine-specific fatal log strings (e.g. Oracle DBCA
            # failure, DB2 fencedid bug) that will never self-heal.
            if fail_patterns:
                for pat in fail_patterns:
                    if podman_logs_contain(container, pat):
                        tail = _tail_logs(container, n=40)
                        tail_block = (
                            f"\n  --- last logs ---\n{tail}\n  --- end logs ---"
                            if tail
                            else ""
                        )
                        msg = (
                            f"[ERROR] {label}: fatal pattern {pat!r} found in "
                            f"container logs after {elapsed}s — aborting early.\n"
                            f"  Inspect with: podman logs {container}{tail_block}"
                        )
                        print(msg, file=sys.stderr, flush=True)
                        raise SystemExit(3)  # rc=3: fatal log pattern matched

            if (
                progress_interval > 0
                and elapsed > 0
                and elapsed % progress_interval == 0
            ):
                remaining = max(0, (timeout - elapsed) // 60)
                print(
                    f"\n    [{elapsed // 60:02d}:{elapsed % 60:02d} elapsed"
                    f" | ~{remaining} min remaining | waiting for {label!r}]",
                    flush=True,
                )

            if elapsed >= timeout:
                msg = (
                    f"[ERROR] {label} not ready after {timeout // 60}m {timeout % 60:02d}s.\n"
                    f"  Run teardown() to reset if the password is the issue."
                )
                print(msg, file=sys.stderr, flush=True)
                raise SystemExit(4)  # rc=4: readiness timeout
    finally:
        _stop.set()
        if log_gen is not None:
            # Close the stream iterator in a daemon thread so that a slow or
            # idle remote SSH socket (e.g. Azure VM with a silent container)
            # cannot stall the caller after readiness is already confirmed.
            # On a local loopback socket close() returns immediately; on a
            # remote socket it may block waiting for the server-side read to
            # unblock, which can take minutes if the container is quiet.
            def _close_gen() -> None:
                try:
                    log_gen.close()  # type: ignore[union-attr]
                except Exception:
                    pass

            threading.Thread(target=_close_gen, daemon=True).start()
        if gz_file is not None:
            try:
                gz_file.close()
            except Exception:
                pass

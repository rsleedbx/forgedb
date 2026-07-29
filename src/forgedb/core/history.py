"""
Append-only execution event log at $FORGEDB_HOME/history.db (default ~/.forgedb2/history.db).

Shape mirrors the Databricks Pipeline event log:
  pipeline_name -> update_id -> flow_name
  event_type    -> create_update | update_progress | flow_progress

Public API:
    begin_update(pipeline_name, origin, params=None, update_id=None) -> UpdateCtx
    UpdateCtx.flow(name, params=None) -> FlowCtx (.metrics dict)
    Op, UpdateState, FlowStatus
    recent_events, update_summary, instance_history, flow_timing_stats

Legacy record() / begin_event() / finish_event() APIs are intentionally dropped.
"""
from __future__ import annotations

import getpass
import json
import sqlite3
import threading
import time
import traceback
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator

from forgedb.core.paths import HISTORY_DB as _DB_PATH


class Op:
    """Canonical pipeline_name and flow_name strings."""
    # pipeline_name
    PROVISION_DATABASE = "provision_database"
    TEARDOWN = "teardown"
    SETUP = "setup"
    STOP = "stop"
    START = "start"
    API_CALL = "api_call"
    MCP_TOOL = "mcp_tool"

    # flow_name
    LOAD_IMAGE = "load_image"
    SAVE_IMAGE = "save_image"
    PROVISION_CONTAINER = "provision_container"
    SAVE_VOLUME = "save_volume"
    LOAD_VOLUME = "load_volume"
    CONFIGURE_LFC = "configure_lfc"
    ENSURE_NETWORK = "ensure_network"
    ENSURE_INSTANCE = "ensure_instance"
    DELETE_INSTANCE = "delete_instance"


class UpdateState:
    CREATED = "CREATED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELED = "CANCELED"


class FlowStatus:
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


_DDL = """
CREATE TABLE IF NOT EXISTS event_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type  TEXT    NOT NULL,
    level       TEXT    NOT NULL DEFAULT 'INFO',
    message     TEXT    NOT NULL DEFAULT '',
    timestamp   TEXT    NOT NULL,
    elapsed_ms  INTEGER,
    outcome     TEXT,
    error       TEXT,
    origin      TEXT    NOT NULL DEFAULT '{}',
    details     TEXT    NOT NULL DEFAULT '{}'
);

CREATE TRIGGER IF NOT EXISTS event_log_no_update
    BEFORE UPDATE ON event_log
BEGIN
    SELECT RAISE(ABORT, 'event_log is append-only: UPDATE is not allowed');
END;

CREATE TRIGGER IF NOT EXISTS event_log_no_delete
    BEFORE DELETE ON event_log
BEGIN
    SELECT RAISE(ABORT, 'event_log is append-only: DELETE is not allowed');
END;

CREATE INDEX IF NOT EXISTS idx_el_update   ON event_log(json_extract(origin,'$.update_id'));
CREATE INDEX IF NOT EXISTS idx_el_instance ON event_log(json_extract(origin,'$.instance'));
CREATE INDEX IF NOT EXISTS idx_el_ts       ON event_log(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_el_flow     ON event_log(json_extract(origin,'$.flow_name'));
"""


_THREAD_LOCAL    = threading.local()   # per-thread connection storage
_INSERT_RETRIES  = 3        # attempts before giving up
_INSERT_BACKOFF  = 0.05    # seconds; doubled each retry (50 ms → 100 ms → 200 ms)


def _recover_stale_wal() -> None:
    """Remove -wal/-shm sidecar files left by a killed writer process.

    SQLite WAL mode creates two sidecar files alongside the main database:
      history.db-wal  — buffered writes not yet checkpointed to the main file
      history.db-shm  — shared-memory index into the WAL

    When a writer process is killed, the sidecar files remain on disk.  A new
    connection normally performs automatic WAL recovery on first open.

    This function is called only after two consecutive connection attempts
    fail — meaning a live writer still holds an exclusive lock, or the sidecar
    files are genuinely stale.  Removing them allows the next open to succeed
    clean; losing a few in-flight rows from a hard kill is acceptable for an
    append-only event log.
    """
    wal = Path(str(_DB_PATH) + "-wal")
    shm = Path(str(_DB_PATH) + "-shm")
    if not wal.exists():
        return
    print(f"  [history] stale WAL detected — removing {wal.name} and {shm.name}")
    for sidecar in (wal, shm):
        try:
            sidecar.unlink(missing_ok=True)
        except OSError as exc:
            print(f"  [history] could not remove {sidecar.name}: {exc}")


def _make_conn(timeout: float) -> sqlite3.Connection:
    """Open history.db, set WAL pragmas, and create the schema."""
    conn = sqlite3.connect(
        str(_DB_PATH),
        check_same_thread=False,
        timeout=timeout,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA wal_autocheckpoint=100")
    conn.executescript(_DDL)
    return conn


def _get_conn() -> sqlite3.Connection:
    """Return this thread's connection, creating it on first call.

    Each thread gets its own ``sqlite3.Connection`` via ``threading.local``.
    WAL mode allows concurrent readers and serialises writers at the file level,
    so no in-process lock is needed between threads.

    Three-stage open:
      1. Fast open (timeout=5 s) — normal case.
      2. Zero-timeout probe    — succeeds if the OS just released a stale lock.
      3. WAL sidecar cleanup   — remove orphaned -wal/-shm, then retry (10 s).
    """
    conn: sqlite3.Connection | None = getattr(_THREAD_LOCAL, "conn", None)
    if conn is not None:
        return conn

    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    for timeout in (5.0, 0.0):
        try:
            _THREAD_LOCAL.conn = _make_conn(timeout)
            return _THREAD_LOCAL.conn
        except sqlite3.OperationalError:
            pass

    _recover_stale_wal()
    try:
        _THREAD_LOCAL.conn = _make_conn(10.0)
        return _THREAD_LOCAL.conn
    except sqlite3.OperationalError as exc:
        raise RuntimeError(
            f"Cannot open history DB at {_DB_PATH} — database locked.\n"
            "If another forgedb process is running, wait for it to finish.\n"
            f"To force-reset: delete {_DB_PATH}-wal and {_DB_PATH}-shm"
        ) from exc


def _reset_conn() -> None:
    """Close and clear this thread's connection.

    Called after a sqlite3.OperationalError so the next ``_get_conn`` call
    opens a fresh connection.
    """
    conn: sqlite3.Connection | None = getattr(_THREAD_LOCAL, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
        _THREAD_LOCAL.conn = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _insert(event_type: str, level: str, message: str, timestamp: str,
            elapsed_ms: int | None, outcome: str | None,
            origin: dict, details: dict, error: str | None = None) -> None:
    """INSERT one row, retrying on transient OperationalError (busy/locked).

    SQLite WAL mode allows one writer at a time.  Concurrent processes contend
    for the write lock; the built-in ``timeout`` in ``_make_conn`` covers most
    wait time, but if a burst of retries exhaust that budget we back off and
    re-open a fresh connection before trying again.
    """
    last_exc: sqlite3.OperationalError | None = None
    for attempt in range(_INSERT_RETRIES):
        try:
            conn = _get_conn()
            conn.execute(
                """INSERT INTO event_log
                   (event_type, level, message, timestamp,
                    elapsed_ms, outcome, error, origin, details)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (event_type, level, message, timestamp,
                 elapsed_ms, outcome, error,
                 json.dumps(origin, default=str),
                 json.dumps(details, default=str)),
            )
            conn.commit()
            return
        except sqlite3.OperationalError as exc:
            last_exc = exc
            _reset_conn()
            if attempt < _INSERT_RETRIES - 1:
                time.sleep(_INSERT_BACKOFF * (2 ** attempt))
    raise RuntimeError(
        f"history DB write failed after {_INSERT_RETRIES} attempts: {last_exc}"
    ) from last_exc


@dataclass
class FlowCtx:
    """Mutable per-flow context; add output values to `metrics` inside the with-block."""
    flow_name: str
    metrics: dict = field(default_factory=dict)


class UpdateCtx:
    """Top-level update; returned by begin_update()."""

    def __init__(self, pipeline_name: str, update_id: str, origin: dict) -> None:
        self.pipeline_name = pipeline_name
        self.update_id = update_id
        self._origin = origin

    def _flow_origin(self, flow_name: str) -> dict:
        return {**self._origin, "flow_name": flow_name}

    @contextmanager
    def flow(self, flow_name: str, params: dict | None = None) -> Generator[FlowCtx, None, None]:
        """Record one sub-step. Emits STARTING + COMPLETED/FAILED rows (never mutated)."""
        t0 = time.monotonic()
        origin = self._flow_origin(flow_name)
        init_params = params or {}

        _insert("flow_progress", "INFO", f"{flow_name}: STARTING",
                _now(), None, None, origin,
                {"flow_progress": {"status": FlowStatus.STARTING,
                                   "params": init_params, "metrics": {}}})

        ctx = FlowCtx(flow_name=flow_name)
        try:
            yield ctx
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            mins, secs = divmod(elapsed_ms // 1000, 60)
            msg = f"{flow_name}: COMPLETED  elapsed={mins}m {secs:02d}s"
            _insert("flow_progress", "INFO", msg,
                    _now(), elapsed_ms, "success", origin,
                    {"flow_progress": {"status": FlowStatus.COMPLETED,
                                       "params": init_params,
                                       "metrics": ctx.metrics}})
            print(f"    [history] {msg}")
        except Exception:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            err = traceback.format_exc()
            _insert("flow_progress", "ERROR", f"{flow_name}: FAILED",
                    _now(), elapsed_ms, "failure", origin,
                    {"flow_progress": {"status": FlowStatus.FAILED,
                                       "params": init_params,
                                       "metrics": ctx.metrics}},
                    error=err)
            raise


@contextmanager
def begin_update(
    pipeline_name: str,
    origin: dict,
    params: dict | None = None,
    update_id: str | None = None,
) -> Generator[UpdateCtx, None, None]:
    """Context manager for one top-level operation.

    Emits create_update + update_progress(RUNNING) + update_progress(COMPLETED|FAILED).
    """
    uid = update_id or str(uuid.uuid4())
    t0 = time.monotonic()
    ts_now = _now()

    full_origin = {
        "scope": origin.get("scope", "forgedb"),
        "cloud": origin.get("cloud", ""),
        "engine": origin.get("engine", ""),
        "instance": origin.get("instance", ""),
        "pipeline_name": pipeline_name,
        "update_id": uid,
        "flow_name": None,
        "user": origin.get("user", getpass.getuser()),
    }

    _insert("create_update", "INFO",
            f"create_update: {pipeline_name}",
            ts_now, None, None, full_origin,
            {"create_update": {"pipeline_name": pipeline_name,
                               "params": params or {}}})
    _insert("update_progress", "INFO",
            f"update_progress: {pipeline_name} RUNNING",
            ts_now, None, None, full_origin,
            {"update_progress": {"state": UpdateState.RUNNING}})

    ctx = UpdateCtx(pipeline_name, uid, full_origin)
    try:
        yield ctx
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        mins, secs = divmod(elapsed_ms // 1000, 60)
        msg = f"update_progress: {pipeline_name} COMPLETED  elapsed={mins}m {secs:02d}s"
        _insert("update_progress", "INFO", msg,
                _now(), elapsed_ms, "success",
                full_origin,
                {"update_progress": {"state": UpdateState.COMPLETED}})
        print(f"  [history] {msg}")

    except Exception:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        err = traceback.format_exc()
        _insert("update_progress", "ERROR",
                f"update_progress: {pipeline_name} FAILED",
                _now(), elapsed_ms, "failure",
                full_origin,
                {"update_progress": {"state": UpdateState.FAILED}},
                error=err)
        raise


# ── Read helpers ───────────────────────────────────────────────────────────────

def _rows(sql: str, params: tuple = ()) -> list[dict]:
    """Execute a SELECT and return results as plain dicts."""
    return [dict(row) for row in _get_conn().execute(sql, params).fetchall()]


def recent_events(limit: int = 20) -> list[dict]:
    return _rows("SELECT * FROM event_log ORDER BY id DESC LIMIT ?", (limit,))


def update_summary(update_id: str) -> dict:
    events = _rows(
        """SELECT * FROM event_log
           WHERE json_extract(origin,'$.update_id')=?
           ORDER BY id""",
        (update_id,))
    if not events:
        return {}
    flow_rows = [r for r in events if r["event_type"] == "flow_progress"]
    total_ms = sum(r["elapsed_ms"] or 0 for r in flow_rows)
    mins, secs = divmod(total_ms // 1000, 60)
    origin = json.loads(events[0]["origin"])
    final = next(
        (r for r in reversed(events)
         if r["event_type"] == "update_progress" and r["outcome"]),
        events[-1],
    )
    return {
        "update_id":     update_id,
        "pipeline_name": origin.get("pipeline_name", ""),
        "instance":      origin.get("instance", ""),
        "cloud":         origin.get("cloud", ""),
        "engine":        origin.get("engine", ""),
        "total_flow_ms": total_ms,
        "elapsed_fmt":   f"{mins}m {secs:02d}s",
        "final_outcome": final["outcome"],
        "flows":         flow_rows,
    }


def instance_history(instance: str, limit: int = 50) -> list[dict]:
    return _rows(
        """SELECT * FROM event_log
           WHERE json_extract(origin,'$.instance')=?
           ORDER BY id DESC LIMIT ?""",
        (instance, limit))


def flow_timing_stats(cloud: str | None = None,
                      engine: str | None = None) -> list[dict]:
    clauses = ["event_type='flow_progress'", "outcome='success'",
               "elapsed_ms IS NOT NULL"]
    args: list = []
    if cloud:
        clauses.append("json_extract(origin,'$.cloud')=?")
        args.append(cloud)
    if engine:
        clauses.append("json_extract(origin,'$.engine')=?")
        args.append(engine)
    where = " AND ".join(clauses)
    return _rows(
        f"""SELECT
              json_extract(origin,'$.cloud')         AS cloud,
              json_extract(origin,'$.engine')        AS engine,
              json_extract(origin,'$.pipeline_name') AS pipeline_name,
              json_extract(origin,'$.flow_name')     AS flow_name,
              COUNT(*)                               AS runs,
              AVG(elapsed_ms)/1000.0                 AS avg_s,
              MIN(elapsed_ms)/1000.0                 AS min_s,
              MAX(elapsed_ms)/1000.0                 AS max_s
            FROM event_log
            WHERE {where}
            GROUP BY cloud, engine, pipeline_name, flow_name
            ORDER BY pipeline_name, flow_name""",
        tuple(args))

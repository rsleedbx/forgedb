"""
forgedb.dbkit.pool — generic connection pool for any connection type.

Works with DBAPI, MongoDB, Cassandra, HTTP sessions, or anything else —
no SQLAlchemy, no protocol assumptions.  The caller provides:

  creator : () -> C     — opens a fresh connection
  closer  : C  -> None  — closes it (default: calls .close() if present)

Inspired by the SimplePool / DbConnPool pattern in
ingestion-notebooks/e2e/pylib/simple_pool.py:

  * ``queue.Queue`` for thread-safe blocking checkout
  * ``version`` integer for invalidation — bumping the version discards all
    idle connections and orphans checked-out ones (they are closed on return
    rather than recycled).
  * Auto-grow: connections are created on demand up to
    ``pool_size + max_overflow``; overflow connections are closed (not
    queued) when released.

Health-check sequence
---------------------
A pool can be configured to validate each connection before handing it to
the caller.  The validation pipeline is a list of ``HealthStep`` objects run
in order:

    HealthStep(probe, repair=None, name="")

For each step the *probe* callable is executed (with the connection as its
sole argument).  If it raises:

  * If no *repair* is configured → raise ``PoolHealthError`` immediately.
  * If *repair* is configured → call ``repair(conn)`` once, then retry
    ``probe(conn)`` exactly once.  If the retry still fails → raise
    ``PoolHealthError``.

The 1→2 (TCP) and 3→4 (connection-test) patterns described in the design
are both instances of this same ``HealthStep`` mechanic.  Pass a custom
``health_checks`` list to extend the pipeline with arbitrary future checks.

Validation timing (``validate_period``)
----------------------------------------
  None    — no validation; connections are handed out unchecked (default)
  0       — every checkout triggers a full validation pass ("dev mode")
  N > 0   — re-validate only if the last check was more than N seconds ago

``warmup=True`` creates and fully validates ``pool_size`` connections on
construction, so the first callers never block on connection creation.

Quick-start examples::

    # DBAPI — check TCP reachability every 30 s, test SELECT 1 on the conn
    pool = Pool(
        creator=lambda: psycopg2.connect(...),
        validate_period=30,
        host="localhost", port=5432,
        test_network=True,
        test_connection=lambda conn: conn.cursor().execute("SELECT 1"),
        repair_connection=lambda conn: None,   # reconnect handled by creator
    )

    # MongoDB — ping on every checkout (validate_period=0)
    pool = Pool(
        creator=lambda: pymongo.MongoClient(...),
        pool_size=1,
        validate_period=0,
        test_connection=lambda client: client.admin.command("ping"),
    )

    # Custom pipeline
    pool = Pool(
        creator=...,
        validate_period=60,
        health_checks=[
            HealthStep(probe=my_tcp_check,   repair=my_restart_service, name="network"),
            HealthStep(probe=my_query_check, repair=my_reset_session,   name="connection"),
            HealthStep(probe=my_auth_check,                              name="auth"),
        ],
    )
"""
from __future__ import annotations

import queue
import socket
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Generator, NamedTuple, TypeVar

C = TypeVar("C")


# ── Public health-check types ─────────────────────────────────────────────────


class PoolHealthError(Exception):
    """Raised when a HealthStep probe fails and cannot be repaired.

    Attributes
    ----------
    step_name:
        The ``HealthStep.name`` of the failing step, e.g. ``"network"`` or
        ``"connection"``.  Use this to distinguish TCP failures from auth
        failures without parsing the error message:

            except PoolHealthError as exc:
                if exc.step_name == "network":
                    return False   # TCP not up yet — keep polling
                raise             # auth / SQL failure — abort
    """

    def __init__(self, message: str, step_name: str = "") -> None:
        super().__init__(message)
        self.step_name = step_name


@dataclass
class HealthStep:
    """One step in the connection validation pipeline.

    Parameters
    ----------
    probe:
        ``(conn) -> None`` — run the check; raise on failure.
        For TCP steps the *conn* argument is ignored; only ``host``/``port``
        passed via closure matter.
    repair:
        Optional ``(conn) -> None`` — called once before retrying *probe*.
        If ``None`` the step fails immediately on any probe error.
    name:
        Label used in ``PoolHealthError`` messages.
    """

    probe: Callable[[object], None]
    repair: Callable[[object], None] | None = field(default=None)
    name: str = field(default="")


def run_health_step(step: HealthStep, conn: object) -> None:
    """Execute one HealthStep: probe → optional repair → retry probe once.

    Raises ``PoolHealthError`` if the probe cannot be satisfied.
    ``PoolHealthError.step_name`` is set to ``step.name`` so callers can
    distinguish which step failed without parsing the error message.
    """
    try:
        step.probe(conn)
        return
    except Exception as probe_err:
        if step.repair is None:
            raise PoolHealthError(
                f"Health check '{step.name}' failed: {probe_err}",
                step_name=step.name,
            ) from probe_err
        try:
            step.repair(conn)
        except Exception as repair_err:
            raise PoolHealthError(
                f"Health check '{step.name}' repair failed: {repair_err}",
                step_name=step.name,
            ) from repair_err
        try:
            step.probe(conn)
        except Exception as retry_err:
            raise PoolHealthError(
                f"Health check '{step.name}' failed after repair: {retry_err}",
                step_name=step.name,
            ) from retry_err


def run_health_checks(steps: list[HealthStep], conn: object) -> None:
    """Run all HealthStep objects in sequence; stop and raise on first failure."""
    for step in steps:
        run_health_step(step, conn)


# ── Internal queue item ───────────────────────────────────────────────────────


class _ConnItem(NamedTuple):
    version: int
    conn: object
    born_at: float       # time.monotonic() when the connection was created
    last_checked: float  # time.monotonic() of last successful health check; 0 = never


# ── Pool ──────────────────────────────────────────────────────────────────────


def _default_closer(conn: object) -> None:
    """Call conn.close() if present; silently skip otherwise."""
    close = getattr(conn, "close", None)
    if close is not None:
        close()


class Pool:
    """Generic connection pool.

    Parameters
    ----------
    creator:
        Zero-argument callable that opens and returns a fresh connection.
        May return any object — DBAPI connection, MongoClient, HTTP session, …
    pool_size:
        Target number of idle connections to keep open.  Default 5.
    max_overflow:
        Extra connections allowed beyond pool_size during bursts.
        Overflow connections are closed (not queued) when released.  Default 10.
    timeout:
        Seconds to wait for an available connection.  Default 30.
    recycle:
        Seconds after which an idle connection is replaced on next checkout.
        -1 disables recycling.  Default 3600 (1 hour).
    closer:
        ``(conn) -> None`` — how to close a connection.  Default: calls
        ``.close()`` if the object has it.

    Validation parameters
    ~~~~~~~~~~~~~~~~~~~~~
    validate_period:
        Controls how often a connection is health-checked before checkout:
          ``None``  — never (default, no overhead)
          ``0``     — every checkout ("dev mode"; expensive)
          ``N > 0`` — re-check only if last check was more than N seconds ago
    warmup:
        If ``True``, create and validate ``pool_size`` connections at
        construction time so the pool is full-ready before first use.
        Requires at least one health-check step to be configured.
    host, port:
        Optional host/port for the TCP probe (required when
        ``test_network=True``).
    test_network:
        If ``True``, prepend a TCP-connect probe to the health-check pipeline.
        Requires ``host`` and ``port``.
    test_connection:
        ``(conn) -> None`` — connection-level check (e.g. ``SELECT 1`` for
        DBAPI, ``client.admin.command('ping')`` for MongoDB).  Appended after
        the network probe if both are set.
    repair_connection:
        ``(conn) -> None`` — shared repair callable used as the ``repair``
        argument for both the TCP and connection-test steps.
    health_checks:
        Explicit ``list[HealthStep]`` that fully overrides ``test_network``,
        ``test_connection``, and ``repair_connection``.  Pass this when you
        need a custom or extended pipeline.
    """

    def __init__(
        self,
        creator: Callable[[], C],
        *,
        pool_size: int = 5,
        max_overflow: int = 10,
        timeout: float = 30.0,
        recycle: int = 3600,
        closer: Callable[[object], None] | None = None,
        # ── validation ──────────────────────────────────────────────────────
        validate_period: float | None = None,
        warmup: bool = False,
        host: str | None = None,
        port: int | None = None,
        test_network: bool = False,
        test_connection: Callable[[object], None] | None = None,
        repair_connection: Callable[[object], None] | None = None,
        health_checks: list[HealthStep] | None = None,
    ) -> None:
        self._creator      = creator
        self._pool_size    = pool_size
        self._max_overflow = max_overflow
        self._timeout      = timeout
        self._recycle      = recycle
        self._closer       = closer if closer is not None else _default_closer

        self._lock  = threading.Lock()
        self._queue: queue.Queue[_ConnItem] = queue.Queue()
        self._version = 0
        self._live    = 0
        # per-connection metadata while checked out: id(conn) -> (born_at, last_checked)
        self._conn_meta: dict[int, tuple[float, float]] = {}

        # validation
        self._validate_period = validate_period
        self._host = host
        self._port = port
        self._health_checks: list[HealthStep] = self._build_steps(
            test_network=test_network,
            test_connection=test_connection,
            repair_connection=repair_connection,
            explicit=health_checks,
        )

        if warmup and self._health_checks:
            self._warmup()

    # ── public API ────────────────────────────────────────────────────────────

    @contextmanager
    def connection(self) -> Generator[object, None, None]:
        """Context manager that yields a validated connection from the pool.

        The connection is returned to the pool on exit (whether clean or
        exception).  To force all connections to be re-created after a server
        restart, call ``invalidate()`` from outside the context.
        """
        conn = self._acquire()
        try:
            yield conn
        finally:
            self._release(conn)

    def invalidate(self, new_creator: Callable[[], C] | None = None) -> None:
        """Bump the version counter — discard idle connections immediately;
        checked-out connections are closed on return instead of re-pooled.

        Pass *new_creator* to swap in a new credentials / endpoint without
        recreating the Pool object (inspired by ``SimplePool.createNewVersion``).
        """
        with self._lock:
            self._version += 1
            if new_creator is not None:
                self._creator = new_creator
        while True:
            try:
                item = self._queue.get_nowait()
                self._do_close(item.conn)
                with self._lock:
                    self._live -= 1
            except queue.Empty:
                break

    def dispose(self) -> None:
        """Close all idle connections.  Alias for ``invalidate()``."""
        self.invalidate()

    # ── stats ─────────────────────────────────────────────────────────────────

    @property
    def pool_size(self) -> int:
        return self._pool_size

    @property
    def live(self) -> int:
        """Total connections created (idle + checked-out)."""
        with self._lock:
            return self._live

    @property
    def idle(self) -> int:
        """Connections currently waiting in the pool."""
        return self._queue.qsize()

    @property
    def checked_out(self) -> int:
        """Connections currently held by callers."""
        return max(0, self.live - self.idle)

    def __repr__(self) -> str:
        return (
            f"Pool(pool_size={self._pool_size}, live={self.live}, "
            f"idle={self.idle}, checked_out={self.checked_out})"
        )

    # ── health-check pipeline ─────────────────────────────────────────────────

    def _build_steps(
        self,
        test_network: bool,
        test_connection: Callable[[object], None] | None,
        repair_connection: Callable[[object], None] | None,
        explicit: list[HealthStep] | None,
    ) -> list[HealthStep]:
        """Build the ordered HealthStep list from named convenience params."""
        if explicit is not None:
            return list(explicit)

        steps: list[HealthStep] = []

        if test_network:
            if not self._host or not self._port:
                raise ValueError("test_network=True requires host and port to be set")
            h, p = self._host, self._port

            def _tcp_probe(conn: object) -> None:  # noqa: ARG001
                try:
                    s = socket.create_connection((h, p), timeout=2.0)
                    s.close()
                except OSError as exc:
                    raise ConnectionError(f"TCP {h}:{p} unreachable: {exc}") from exc

            steps.append(HealthStep(probe=_tcp_probe, repair=repair_connection, name="network"))

        if test_connection is not None:
            steps.append(
                HealthStep(probe=test_connection, repair=repair_connection, name="connection")
            )

        return steps

    def _should_check(self, last_checked: float) -> bool:
        """True if a health-check pass is due for this connection."""
        if self._validate_period is None or not self._health_checks:
            return False
        if self._validate_period == 0.0:
            return True
        return time.monotonic() - last_checked > self._validate_period

    def _validate_and_track(
        self, conn: object, born_at: float, last_checked: float
    ) -> object:
        """Run health checks if due, then register the connection in _conn_meta."""
        if self._should_check(last_checked):
            try:
                run_health_checks(self._health_checks, conn)
                last_checked = time.monotonic()
            except PoolHealthError:
                self._do_close(conn)
                with self._lock:
                    self._live -= 1
                raise
        self._conn_meta[id(conn)] = (born_at, last_checked)
        return conn

    def _warmup(self) -> None:
        """Create and validate pool_size connections upfront."""
        items: list[tuple[object, float]] = []
        for _ in range(self._pool_size):
            conn = self._creator()
            with self._lock:
                self._live += 1
            now = time.monotonic()
            run_health_checks(self._health_checks, conn)  # raises on failure
            items.append((conn, now))
        for conn, now in items:
            self._queue.put(_ConnItem(
                version=self._version, conn=conn, born_at=now, last_checked=now
            ))

    # ── internals ─────────────────────────────────────────────────────────────

    def _acquire(self) -> object:
        """Check out a connection, blocking up to self._timeout seconds."""
        deadline = time.monotonic() + self._timeout

        while True:
            # 1. Try an idle connection.
            try:
                item = self._queue.get_nowait()
                if self._is_stale(item):
                    self._do_close(item.conn)
                    with self._lock:
                        self._live -= 1
                    continue
                return self._validate_and_track(item.conn, item.born_at, item.last_checked)
            except queue.Empty:
                pass

            # 2. Create a new connection if below the hard limit.
            with self._lock:
                if self._live < self._pool_size + self._max_overflow:
                    self._live += 1
                    do_create = True
                else:
                    do_create = False

            if do_create:
                conn = self._creator()
                now = time.monotonic()
                return self._validate_and_track(conn, now, 0.0)

            # 3. Pool at capacity — wait for a return.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Pool.connection() timed out after {self._timeout}s "
                    f"(pool_size={self._pool_size}, max_overflow={self._max_overflow}, "
                    f"live={self._live})"
                )
            try:
                item = self._queue.get(timeout=min(remaining, 0.5))
                if self._is_stale(item):
                    self._do_close(item.conn)
                    with self._lock:
                        self._live -= 1
                    continue
                return self._validate_and_track(item.conn, item.born_at, item.last_checked)
            except queue.Empty:
                continue

    def _release(self, conn: object) -> None:
        """Return a connection to the idle queue, or close it if the pool is full."""
        born_at, last_checked = self._conn_meta.pop(id(conn), (time.monotonic(), 0.0))

        with self._lock:
            ver = self._version
            idle_now = self._queue.qsize()
            keep = idle_now < self._pool_size

        if keep:
            self._queue.put(_ConnItem(
                version=ver, conn=conn, born_at=born_at, last_checked=last_checked
            ))
        else:
            self._do_close(conn)
            with self._lock:
                self._live -= 1

    def _is_stale(self, item: _ConnItem) -> bool:
        stale_version = item.version != self._version
        stale_age = (
            self._recycle >= 0 and
            time.monotonic() - item.born_at > self._recycle
        )
        return stale_version or stale_age

    def _do_close(self, conn: object) -> None:
        try:
            self._closer(conn)
        except Exception:
            pass

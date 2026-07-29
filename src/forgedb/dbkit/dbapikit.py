"""
forgedb.dbkit.dbapikit — Pool subclass for DBAPI 2.0 connections.

Extends the generic ``Pool`` with helpers that assume the standard DBAPI
cursor protocol: ``conn.cursor()``, ``cursor.execute()``, ``conn.commit()``,
``conn.rollback()``, ``cursor.fetchone()``, ``cursor.fetchall()``.

Works with any DBAPI driver — psycopg2, pymysql, oracledb, ibm_db_dbi,
mssql_python, informix_db, etc.

Not suitable for MongoDB, Cassandra, or other non-DBAPI connection types;
use ``Pool`` directly (or a purpose-built subclass) for those.

Usage::

    import psycopg2
    from forgedb.dbkit import DBAPIPool

    pool = DBAPIPool(
        creator=lambda: psycopg2.connect(host=..., dbname=..., user=..., password=...),
        pool_size=1,
    )

    pool.run("CREATE SCHEMA IF NOT EXISTS myschema")

    pool.run_many([
        "CREATE TABLE IF NOT EXISTS t (id SERIAL PRIMARY KEY, v TEXT)",
        "CREATE INDEX IF NOT EXISTS idx_v ON t (v)",
    ])

    count = pool.scalar("SELECT COUNT(*) FROM t")

    rows = pool.query("SELECT id, v FROM t WHERE v = %s", ("hello",))

    pool.dispose()
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Callable, Generator

from .pool import Pool
from .result import Connection, Result, _pool_begin, _pool_connect


class DBAPIPool(Pool):
    """``Pool`` subclass with DBAPI 2.0 cursor-protocol convenience helpers.

    All four helpers share one connection per call (checked out from the pool
    and returned on completion) and roll back automatically on failure so the
    connection is always returned in a clean transaction state.

    Pass ``autocommit=True`` when the underlying driver connection was created
    with autocommit enabled (e.g. ``mssql_python.connect(conn_str, autocommit=True)``).
    ``run()`` and ``run_many()`` will skip ``conn.commit()`` / ``conn.rollback()``
    since the driver already commits each statement immediately.
    """

    def __init__(self, *args: object, autocommit: bool = False, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self._autocommit = autocommit

    # ── URL constructor ───────────────────────────────────────────────────────

    @classmethod
    def from_url(cls, url: str, pool_size: int = 1, **kwargs: object) -> "DBAPIPool":
        """Create a ``DBAPIPool`` from a SQLAlchemy-style connection URL.

        Accepts the same URL format returned by testcontainers'
        ``get_connection_url()``, making it a drop-in alternative to
        ``sqlalchemy.create_engine()`` with no SQLAlchemy dependency:

        .. code-block:: python

            from testcontainers.postgres import PostgresContainer
            from forgedb.dbkit import DBAPIPool, text

            with PostgresContainer("postgres:16") as pg:
                engine = DBAPIPool.from_url(pg.get_connection_url())
                with engine.begin() as conn:
                    result = conn.execute(text("select version()"))
                    version, = result.fetchone()

        Supported dialects:

        +--------------------+------------------------------------+
        | URL prefix         | Driver used                        |
        +====================+====================================+
        | ``postgresql+*``   | psycopg2                           |
        | ``mysql+*``        | pymysql                            |
        | ``mariadb+*``      | pymysql                            |
        | ``mssql+*``        | mssql-python                       |
        | ``oracle+*``       | oracledb                           |
        | ``hive://``        | pyhive (Spark Thrift Server)       |
        +--------------------+------------------------------------+
        """
        from ._url import creator_from_url
        creator, host, port = creator_from_url(url)
        return cls(creator=creator, pool_size=pool_size, host=host, port=port, **kwargs)  # type: ignore[arg-type]

    # ── SQLAlchemy Core-style API ─────────────────────────────────────────────

    @contextmanager
    def connect(self) -> Generator[Connection, None, None]:
        """Yield a ``Connection`` for manual transaction control.

        Mirrors ``sqlalchemy.engine.Engine.connect()``.  The caller is
        responsible for calling ``.commit()`` or ``.rollback()``.

        Usage::

            with pool.connect() as conn:
                result = conn.execute(text("SELECT id FROM t"))
                rows = result.fetchall()
                conn.commit()
        """
        with _pool_connect(self) as conn:
            yield conn

    @contextmanager
    def begin(self) -> Generator[Connection, None, None]:
        """Yield a ``Connection`` that auto-commits on clean exit.

        Mirrors ``sqlalchemy.engine.Engine.begin()``.  Rolls back and
        re-raises on any exception.

        Usage::

            with pool.begin() as conn:
                conn.execute(text("INSERT INTO t (v) VALUES (%s)"), ("val",))
        """
        with _pool_begin(self) as conn:
            yield conn

    # ── one-shot helpers (original API, kept for backward compat) ─────────────

    def run(self, sql: str, params: tuple = ()) -> None:
        """Execute one statement and commit.

        Parameters
        ----------
        sql:
            SQL string to execute.
        params:
            Optional bound parameters forwarded to ``cursor.execute()``.
        """
        with self.connection() as conn:
            cur = conn.cursor()  # type: ignore[union-attr]
            try:
                cur.execute(sql, params) if params else cur.execute(sql)
                if not self._autocommit:
                    conn.commit()  # type: ignore[union-attr]
            except Exception:
                if not self._autocommit:
                    try:
                        conn.rollback()  # type: ignore[union-attr]
                    except Exception:
                        pass
                raise

    def run_many(self, sqls: list[str]) -> None:
        """Execute multiple no-parameter statements.

        When ``autocommit=False`` (default), all statements run in a single
        transaction committed at the end — rolls back the whole batch on failure.

        When ``autocommit=True``, each statement is committed immediately by the
        driver; ``commit()`` and ``rollback()`` are skipped.
        """
        with self.connection() as conn:
            cur = conn.cursor()  # type: ignore[union-attr]
            try:
                for sql in sqls:
                    cur.execute(sql)
                if not self._autocommit:
                    conn.commit()  # type: ignore[union-attr]
            except Exception:
                if not self._autocommit:
                    try:
                        conn.rollback()  # type: ignore[union-attr]
                    except Exception:
                        pass
                raise

    def scalar(self, sql: str, params: tuple = ()) -> object:
        """Execute a SELECT and return the first column of the first row.

        Returns ``None`` when the query produces no rows.
        """
        with self.connection() as conn:
            cur = conn.cursor()  # type: ignore[union-attr]
            cur.execute(sql, params) if params else cur.execute(sql)
            row = cur.fetchone()  # type: ignore[union-attr]
            return row[0] if row else None

    def query(self, sql: str, params: tuple = ()) -> list:
        """Execute a SELECT and return all rows as a list of tuples."""
        with self.connection() as conn:
            cur = conn.cursor()  # type: ignore[union-attr]
            cur.execute(sql, params) if params else cur.execute(sql)
            return list(cur.fetchall())  # type: ignore[union-attr]

    def ready_check(self) -> Callable[[], bool]:
        """Return a ``Callable[[], bool]`` for use in container readiness polling loops.

        Each invocation of the returned callable creates a fresh single-connection
        pool, runs ``probe()``, and disposes it.  The caller never manages a
        long-lived pool — this is purely for startup readiness detection.

        Failure semantics match ``probe()``:

        * TCP unreachable → ``RuntimeError`` caught internally → ``False``
          (container still starting; keep polling)
        * Auth / SQL failure → ``False`` (bad credentials; keep polling)
        * ``SELECT 1`` succeeds → ``True`` (container ready)

        To abort the polling loop early on auth failures instead of retrying
        indefinitely, catch ``PoolHealthError`` with ``step_name == "connection"``
        inside the returned callable and re-raise or call ``sys.exit()``.

        Usage in a podman_op.py::

            def _ready(container, host_port, admin_pw, profile):
                from forgedb.engines.mysql.configure import _pool
                return _pool("localhost", host_port, "root", admin_pw, "information_schema").ready_check()
        """
        creator = self._creator
        host, port = self._host, self._port
        pool_cls = type(self)

        def _check() -> bool:
            p = pool_cls(creator=creator, pool_size=1, host=host, port=port)
            try:
                return p.probe()
            except RuntimeError:
                return False

        return _check

    def probe(self, query: str = "SELECT 1") -> bool:
        """One-shot TCP guard + query probe; disposes the pool unconditionally.

        If ``host`` and ``port`` were passed to the pool constructor, checks TCP
        reachability first and raises ``RuntimeError`` if the port is unreachable.
        Returns ``True`` if *query* succeeds, ``False`` on any driver/auth error.

        Canonical usage — build a pool that carries its own host/port, then
        delegate the full readiness check to ``probe()``:

            return _pool(host, port, user, password, schema).probe()
        """
        if self._host and self._port:
            from forgedb.core.net_probe import tcp_reachable
            if not tcp_reachable(self._host, self._port):
                raise RuntimeError(
                    f"TCP connection to {self._host}:{self._port} failed"
                    " - host unreachable or firewall blocking"
                )
        try:
            self.scalar(query)
            return True
        except Exception:
            return False
        finally:
            self.dispose()

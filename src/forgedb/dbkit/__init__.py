"""
forgedb.dbkit — generic connection pool kit.

Manages connections for any database or connection type — DBAPI, MongoDB,
Cassandra, HTTP sessions, or anything with a ``.close()`` method.  No
SQLAlchemy, no ORM, no SQL generation.

Pool mechanics
~~~~~~~~~~~~~~
  * Pure-Python ``queue.Queue`` — no external pool dependencies
  * Auto-grow up to ``pool_size + max_overflow``
  * Blocking checkout with configurable timeout
  * Connection recycling by age (``recycle`` seconds)
  * Version-based invalidation (``pool.invalidate()``) for credential
    rotation or server restarts

Health-check pipeline
~~~~~~~~~~~~~~~~~~~~~
Each pool can run an ordered list of ``HealthStep`` probes before handing
a connection to the caller.  The pattern for each step is:

    probe(conn)
    → if fails and repair is configured: repair(conn), retry probe once
    → if still fails: raise PoolHealthError

Validation frequency is controlled by ``validate_period``:

    None  — never check (default)
    0     — every checkout ("dev mode")
    N > 0 — re-check only if the last check was more than N seconds ago

Three pool classes — pick the one that matches your connection protocol:

  ``Pool``       — generic; works with anything that has a ``.close()`` method
  ``DBAPIPool``  — extends Pool with run/run_many/scalar/query (DBAPI 2.0 cursor protocol)
                   + SQLAlchemy Core-style connect()/begin()/execute()/Result/Row
  ``MongoPool``  — extends Pool with ping/count/find_one/command (pymongo MongoClient)

SQLAlchemy Core-compatible API::

    from forgedb.dbkit import DBAPIPool, text

    pool = DBAPIPool(creator=lambda: psycopg2.connect(...), pool_size=3)

    # engine.connect() style — manual commit
    with pool.connect() as conn:
        result = conn.execute(text("SELECT id, name FROM t WHERE id = %s"), (1,))
        for row in result.fetchall():
            print(row["name"], row[0])   # name and positional access
        conn.commit()

    # engine.begin() style — auto-commit / auto-rollback
    with pool.begin() as conn:
        conn.execute(text("INSERT INTO t (v) VALUES (%s)"), ("hello",))

    # Result methods
    with pool.connect() as conn:
        count  = conn.execute(text("SELECT COUNT(*) FROM t")).scalar()
        record = conn.execute(text("SELECT * FROM t WHERE id = %s"), (1,)).one()
        dicts  = conn.execute(text("SELECT * FROM t")).mappings()
        cols   = conn.execute(text("SELECT * FROM t")).keys()

Quick start — DBAPI (SQL databases) — original one-shot API::

    import psycopg2
    from forgedb.dbkit import DBAPIPool

    pool = DBAPIPool(
        creator=lambda: psycopg2.connect(
            host="localhost", port=5432,
            user="lfc_user", password="...",
            dbname="lfctest", sslmode="disable",
        ),
        pool_size=3,
    )
    pool.run("CREATE TABLE IF NOT EXISTS t (id SERIAL PRIMARY KEY)")
    rows = pool.query("SELECT * FROM t")
    count = pool.scalar("SELECT COUNT(*) FROM t")
    pool.dispose()

Quick start — MongoDB::

    import pymongo
    from forgedb.dbkit import MongoPool

    pool = MongoPool(
        creator=lambda: pymongo.MongoClient(
            host="localhost", port=27017,
            username="admin", password="...",
            authSource="admin", directConnection=True,
        ),
        pool_size=1,
    )
    pool.ping()
    cols = pool.list_collections("lfctest")
    pool.dispose()

Generic / custom connection type::

    import requests
    pool = create_pool(creator=lambda: requests.Session(), pool_size=3)
    with pool.connection() as session:
        r = session.get("https://example.com")

Custom health-check pipeline::

    from forgedb.dbkit import DBAPIPool, HealthStep
    pool = DBAPIPool(
        creator=...,
        validate_period=60,
        health_checks=[
            HealthStep(probe=my_tcp_check,   repair=my_restart,   name="network"),
            HealthStep(probe=my_query_check, repair=my_reconnect, name="connection"),
        ],
    )
"""
from __future__ import annotations

from typing import Callable

from .dbapikit import DBAPIPool
from .mongokit import MongoPool
from .pool import HealthStep, Pool, PoolHealthError, run_health_checks, run_health_step
from .result import (
    Connection,
    MultipleResultsFound,
    NoResultFound,
    Result,
    Row,
    text,
)

__all__ = [
    # pool classes
    "Pool",
    "DBAPIPool",
    "MongoPool",
    # pool factories
    "create_engine",
    "create_pool",
    # health checks
    "PoolHealthError",
    "HealthStep",
    "run_health_step",
    "run_health_checks",
    # SQLAlchemy Core-compatible API
    "Connection",
    "Result",
    "Row",
    "text",
    "NoResultFound",
    "MultipleResultsFound",
]


def create_engine(url: str, **kwargs: object) -> DBAPIPool:
    """Create a ``DBAPIPool`` from a SQLAlchemy-style connection URL.

    Drop-in for ``sqlalchemy.create_engine()`` with no SQLAlchemy dependency::

        import forgedb.dbkit as sa          # instead of: import sqlalchemy as sa
        engine = sa.create_engine(url)      # same call, no ORM overhead
        with engine.begin() as conn:
            result = conn.execute(sa.text("SELECT 1"))
    """
    return DBAPIPool.from_url(url, **kwargs)  # type: ignore[arg-type]


def create_pool(
    creator: Callable[[], object],
    *,
    pool_size: int = 5,
    max_overflow: int = 10,
    timeout: float = 30.0,
    recycle: int = 3600,
    closer: Callable[[object], None] | None = None,
    # ── validation ────────────────────────────────────────────────────────────
    validate_period: float | None = None,
    warmup: bool = False,
    host: str | None = None,
    port: int | None = None,
    test_network: bool = False,
    test_connection: Callable[[object], None] | None = None,
    repair_connection: Callable[[object], None] | None = None,
    health_checks: list[HealthStep] | None = None,
) -> Pool:
    """Wrap a caller-supplied *creator* in a ``Pool``.

    The caller is fully responsible for constructing the connection — dbkit
    imposes no driver dependencies.  Any zero-argument callable that opens
    and returns a connection works: DBAPI driver, ``MongoClient``, HTTP
    session, etc.

    Parameters
    ----------
    creator:
        Zero-argument callable that opens and returns a fresh connection.
    pool_size:
        Connections to keep open.  Default 5.
    max_overflow:
        Extra connections allowed during bursts.  Default 10.
    timeout:
        Seconds to wait for a connection checkout.  Default 30.
    recycle:
        Seconds before an idle connection is replaced.  -1 disables.  Default 3600.
    closer:
        ``(conn) -> None`` — how to close a connection.
        Default: calls ``.close()`` if present.
    validate_period:
        ``None`` = no validation; ``0`` = every checkout; ``N`` = re-check
        if last check was more than N seconds ago.
    warmup:
        Pre-create and validate ``pool_size`` connections on construction.
    host, port:
        Used only for the TCP-connect probe when ``test_network=True``.
    test_network:
        Prepend a TCP-connect probe to the health-check pipeline.
        Requires ``host`` and ``port``.
    test_connection:
        ``(conn) -> None`` — connection-level check (e.g. ``SELECT 1``).
    repair_connection:
        ``(conn) -> None`` — repair callable for both TCP and connection steps.
    health_checks:
        Explicit ``list[HealthStep]`` overriding ``test_network``,
        ``test_connection``, and ``repair_connection``.
    """
    return Pool(
        creator,
        pool_size=pool_size,
        max_overflow=max_overflow,
        timeout=timeout,
        recycle=recycle,
        closer=closer,
        validate_period=validate_period,
        warmup=warmup,
        host=host,
        port=port,
        test_network=test_network,
        test_connection=test_connection,
        repair_connection=repair_connection,
        health_checks=health_checks,
    )

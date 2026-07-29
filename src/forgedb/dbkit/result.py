"""
forgedb.dbkit.result — SQLAlchemy Core-compatible Row, Result, and Connection.

Provides the same ergonomics as SQLAlchemy's Core result API on top of any
DBAPI 2.0 connection, with no SQLAlchemy dependency.

Key types
---------
Row
    Immutable row object supporting positional (``row[0]``), name
    (``row["col"]``), and attribute (``row.col``) access plus tuple
    unpacking.  Column names are lower-cased for case-insensitive lookup.

Result
    Wraps a DBAPI cursor.  Mirrors the SQLAlchemy ``CursorResult`` surface:
    ``.fetchall()``, ``.fetchone()``, ``.scalar()``, ``.scalar_one()``,
    ``.mappings()``, ``.keys()``, ``.rowcount``.

Connection
    Wraps a raw DBAPI connection.  Exposes ``.execute(sql, params)``,
    ``.commit()``, ``.rollback()``, and ``.raw`` for the underlying conn.

Usage — mirrors SQLAlchemy Core exactly::

    with pool.connect() as conn:
        result = conn.execute(text("SELECT id, name FROM t WHERE id = %s"), (1,))
        for row in result.fetchall():
            print(row["name"], row[0])   # name access and positional

    with pool.begin() as conn:           # auto-commits on success
        conn.execute(text("INSERT INTO t (v) VALUES (%s)"), ("hello",))

Exceptions
----------
NoResultFound
    Raised by ``Result.scalar_one()`` when the query returns no rows.
MultipleResultsFound
    Raised by ``Result.scalar_one()`` when the query returns more than one row.

Param format note
-----------------
``dbkit`` does **not** normalise SQL parameter markers.  Pass whatever style
the underlying driver expects:

  * psycopg2, pymysql, pymssql  → ``%s`` positional with a tuple
  * oracledb, ibm_db_dbi        → ``:name`` named with a dict
  * sqlite3                     → ``?`` positional with a tuple

``text()`` is provided as an identity function for source-level compatibility
with code written against SQLAlchemy Core (``text("SELECT 1")`` → ``"SELECT 1"``).
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Generator, Iterator


# ── Exceptions ────────────────────────────────────────────────────────────────


class NoResultFound(Exception):
    """Raised by ``Result.scalar_one()`` when no rows are returned."""


class MultipleResultsFound(Exception):
    """Raised by ``Result.scalar_one()`` when more than one row is returned."""


# ── Row ───────────────────────────────────────────────────────────────────────


class Row:
    """An immutable database row with positional, name, and attribute access.

    Column names are lower-cased so lookups are case-insensitive.

    Examples
    --------
    >>> row = Row((42, "alice"), ["id", "name"])
    >>> row[0]          # positional
    42
    >>> row["name"]     # name access
    'alice'
    >>> row.id          # attribute access
    42
    >>> id_, name = row  # tuple unpacking
    >>> dict(row._mapping)
    {'id': 42, 'name': 'alice'}
    """

    __slots__ = ("_data", "_keys")

    def __init__(self, data: tuple, keys: list[str]) -> None:
        object.__setattr__(self, "_data", data)
        object.__setattr__(self, "_keys", [k.lower() for k in keys])

    # ── access ────────────────────────────────────────────────────────────────

    def __getitem__(self, key: int | str) -> object:
        if isinstance(key, int):
            return self._data[key]
        try:
            return self._data[self._keys.index(key.lower())]
        except ValueError:
            raise KeyError(key) from None

    def __getattr__(self, name: str) -> object:
        try:
            return self._data[self._keys.index(name.lower())]
        except ValueError:
            raise AttributeError(f"Row has no column {name!r}") from None

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Row is immutable")

    # ── iteration & comparison ────────────────────────────────────────────────

    def __iter__(self) -> Iterator:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Row):
            return self._data == other._data
        if isinstance(other, tuple):
            return self._data == other
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._data)

    def __repr__(self) -> str:
        pairs = ", ".join(f"{k}={v!r}" for k, v in zip(self._keys, self._data))
        return f"Row({pairs})"

    # ── helpers ───────────────────────────────────────────────────────────────

    @property
    def _mapping(self) -> dict:
        """Return a ``dict`` view of this row keyed by column name."""
        return dict(zip(self._keys, self._data))

    def keys(self) -> list[str]:
        """Return the column names for this row."""
        return list(self._keys)

    def _asdict(self) -> dict:
        """Alias for ``_mapping`` — compatible with ``NamedTuple._asdict()``."""
        return self._mapping


# ── Result ────────────────────────────────────────────────────────────────────


class Result:
    """Wraps a DBAPI cursor to provide SQLAlchemy ``CursorResult``-style access.

    Constructed by ``Connection.execute()``; not normally instantiated directly.

    Notes
    -----
    Column names are taken from ``cursor.description`` and lower-cased.
    For DML statements (INSERT/UPDATE/DELETE) ``cursor.description`` is
    ``None`` — ``.keys()`` returns ``[]`` and fetch methods return ``[]`` /
    ``None``.
    """

    def __init__(self, cursor: object) -> None:
        self._cursor = cursor
        self._keys: list[str] = (
            [col[0].lower() for col in cursor.description]  # type: ignore[union-attr]
            if getattr(cursor, "description", None)
            else []
        )

    # ── metadata ──────────────────────────────────────────────────────────────

    def keys(self) -> list[str]:
        """Return the column names produced by the query."""
        return list(self._keys)

    @property
    def rowcount(self) -> int:
        """Number of rows affected by the last DML statement, or -1 if unknown."""
        return getattr(self._cursor, "rowcount", -1)  # type: ignore[return-value]

    # ── fetch ─────────────────────────────────────────────────────────────────

    def _make_row(self, raw: tuple) -> Row:
        return Row(raw, self._keys)

    def fetchone(self) -> Row | None:
        """Fetch the next row, or ``None`` if no more rows."""
        raw = self._cursor.fetchone()  # type: ignore[union-attr]
        return self._make_row(raw) if raw is not None else None

    def fetchall(self) -> list[Row]:
        """Fetch all remaining rows."""
        return [self._make_row(r) for r in self._cursor.fetchall()]  # type: ignore[union-attr]

    def fetchmany(self, size: int) -> list[Row]:
        """Fetch up to *size* rows."""
        return [self._make_row(r) for r in self._cursor.fetchmany(size)]  # type: ignore[union-attr]

    def __iter__(self) -> Iterator[Row]:
        while True:
            row = self.fetchone()
            if row is None:
                break
            yield row

    # ── scalars ───────────────────────────────────────────────────────────────

    def scalar(self) -> object:
        """Return the first column of the first row, or ``None`` if no rows."""
        row = self.fetchone()
        return row[0] if row is not None else None

    def scalar_one(self) -> object:
        """Return the first column of the first row; raise if 0 or >1 rows.

        Raises
        ------
        NoResultFound
            When the query returns no rows.
        MultipleResultsFound
            When the query returns more than one row.
        """
        row = self.fetchone()
        if row is None:
            raise NoResultFound("scalar_one() expected one row, got none")
        extra = self._cursor.fetchone()  # type: ignore[union-attr]
        if extra is not None:
            raise MultipleResultsFound("scalar_one() expected one row, got multiple")
        return row[0]

    def scalar_one_or_none(self) -> object:
        """Return the first column of the first row, or ``None`` if no rows.

        Raises ``MultipleResultsFound`` if more than one row is returned.
        """
        row = self.fetchone()
        if row is None:
            return None
        extra = self._cursor.fetchone()  # type: ignore[union-attr]
        if extra is not None:
            raise MultipleResultsFound(
                "scalar_one_or_none() expected zero or one row, got multiple"
            )
        return row[0]

    # ── mappings ──────────────────────────────────────────────────────────────

    def mappings(self) -> list[dict]:
        """Return all rows as a list of ``{column: value}`` dicts."""
        return [r._mapping for r in self.fetchall()]

    def one(self) -> Row:
        """Return exactly one ``Row``; raise if 0 or >1 rows."""
        row = self.fetchone()
        if row is None:
            raise NoResultFound("one() expected one row, got none")
        extra = self._cursor.fetchone()  # type: ignore[union-attr]
        if extra is not None:
            raise MultipleResultsFound("one() expected one row, got multiple")
        return row

    def one_or_none(self) -> Row | None:
        """Return one ``Row``, ``None`` if empty; raise if >1 rows."""
        row = self.fetchone()
        if row is None:
            return None
        extra = self._cursor.fetchone()  # type: ignore[union-attr]
        if extra is not None:
            raise MultipleResultsFound(
                "one_or_none() expected zero or one row, got multiple"
            )
        return row

    def first(self) -> Row | None:
        """Return the first ``Row``, or ``None`` if no rows (discards the rest)."""
        return self.fetchone()


# ── Connection ────────────────────────────────────────────────────────────────


class Connection:
    """Wraps a DBAPI connection to expose SQLAlchemy Core-style ``.execute()``.

    Obtained from ``DBAPIPool.connect()`` or ``DBAPIPool.begin()``.
    Do not construct directly.

    Parameters style
    ----------------
    ``execute()`` passes *params* straight to the driver's
    ``cursor.execute(sql, params)``.  Use whatever marker the driver expects:

    * psycopg2 / pymysql → ``%s`` with a tuple: ``execute(sql, (val,))``
    * oracledb → ``:name`` with a dict: ``execute(sql, {"name": val})``
    * ibm_db_dbi → ``?`` with a tuple: ``execute(sql, (val,))``
    """

    __slots__ = ("_conn",)

    def __init__(self, raw_conn: object) -> None:
        object.__setattr__(self, "_conn", raw_conn)

    # ── query ─────────────────────────────────────────────────────────────────

    def execute(self, sql: str, params: tuple | dict | None = None) -> Result:
        """Execute *sql* and return a ``Result``.

        Parameters
        ----------
        sql:
            SQL string, possibly with driver-specific parameter markers.
        params:
            Positional tuple or named dict forwarded to ``cursor.execute()``.
            ``None`` means no parameters.
        """
        cur = self._conn.cursor()  # type: ignore[union-attr]
        if params is not None:
            cur.execute(sql, params)
        else:
            cur.execute(sql)
        return Result(cur)

    # ── transaction ───────────────────────────────────────────────────────────

    def commit(self) -> None:
        """Commit the current transaction."""
        self._conn.commit()  # type: ignore[union-attr]

    def rollback(self) -> None:
        """Roll back the current transaction."""
        self._conn.rollback()  # type: ignore[union-attr]

    # ── escape hatch ──────────────────────────────────────────────────────────

    @property
    def raw(self) -> object:
        """The underlying DBAPI connection object."""
        return self._conn

    def __repr__(self) -> str:
        return f"Connection(raw={self._conn!r})"


# ── text() ────────────────────────────────────────────────────────────────────


def text(sql: str) -> str:
    """Mark *sql* as a literal SQL string — identity function.

    Provided for source-level compatibility with code written against
    SQLAlchemy Core where ``text()`` is required to distinguish raw SQL from
    ORM constructs.  In dbkit every string is always treated as SQL, so this
    is a no-op.

    Example
    -------
    >>> from forgedb.dbkit import text
    >>> with pool.connect() as conn:
    ...     conn.execute(text("SELECT 1"))
    """
    return sql


# ── connect() / begin() context managers (added to DBAPIPool) ─────────────────
# These are not standalone — they are mixed into DBAPIPool in dbapikit.py.
# Defined here to keep all the Core-API pieces in one file.


@contextmanager
def _pool_connect(pool: object) -> Generator[Connection, None, None]:
    """``engine.connect()`` analogue — manual transaction management.

    Yields a ``Connection``; caller is responsible for calling
    ``.commit()`` or ``.rollback()``.

    Usage::

        with pool.connect() as conn:
            result = conn.execute(text("SELECT 1"))
            conn.commit()
    """
    with pool.connection() as raw:  # type: ignore[union-attr]
        yield Connection(raw)


@contextmanager
def _pool_begin(pool: object) -> Generator[Connection, None, None]:
    """``engine.begin()`` analogue — auto-commit / auto-rollback.

    Commits on clean exit; rolls back (and re-raises) on any exception.

    Usage::

        with pool.begin() as conn:
            conn.execute(text("INSERT INTO t (v) VALUES (%s)"), ("hello",))
    """
    with pool.connection() as raw:  # type: ignore[union-attr]
        conn = Connection(raw)
        try:
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise

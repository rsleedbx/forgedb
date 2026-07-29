"""
tests for forgedb.dbkit.result — Row, Result, Connection, connect(), begin(), text().

Unit tests run without any database (using a mock cursor).
Live tests (--live) run against the running PostgreSQL container.
"""
from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from forgedb.dbkit.result import (
    Connection,
    MultipleResultsFound,
    NoResultFound,
    Result,
    Row,
    text,
)


# ── Row ───────────────────────────────────────────────────────────────────────

class TestRow:
    def _row(self):
        return Row((42, "alice"), ["id", "name"])

    def test_positional_access(self):
        row = self._row()
        assert row[0] == 42
        assert row[1] == "alice"

    def test_name_access(self):
        row = self._row()
        assert row["id"] == 42
        assert row["name"] == "alice"

    def test_name_access_case_insensitive(self):
        row = self._row()
        assert row["ID"] == 42
        assert row["Name"] == "alice"

    def test_attribute_access(self):
        row = self._row()
        assert row.id == 42
        assert row.name == "alice"

    def test_tuple_unpacking(self):
        id_, name = self._row()
        assert id_ == 42
        assert name == "alice"

    def test_len(self):
        assert len(self._row()) == 2

    def test_mapping(self):
        assert self._row()._mapping == {"id": 42, "name": "alice"}

    def test_keys(self):
        assert self._row().keys() == ["id", "name"]

    def test_equality_with_row(self):
        assert self._row() == Row((42, "alice"), ["id", "name"])

    def test_equality_with_tuple(self):
        assert self._row() == (42, "alice")

    def test_missing_key(self):
        with pytest.raises(KeyError):
            _ = self._row()["missing"]

    def test_missing_attr(self):
        with pytest.raises(AttributeError):
            _ = self._row().missing

    def test_immutable(self):
        with pytest.raises(AttributeError):
            self._row().id = 99  # type: ignore[misc]

    def test_repr(self):
        assert repr(self._row()) == "Row(id=42, name='alice')"


# ── Result ────────────────────────────────────────────────────────────────────

def _mock_cursor(rows: list[tuple], col_names: list[str]) -> MagicMock:
    cur = MagicMock()
    cur.description = [(name, None, None, None, None, None, None) for name in col_names]
    cur.rowcount = len(rows)
    remaining = list(rows)

    def _fetchone():
        return remaining.pop(0) if remaining else None

    def _fetchall():
        result, remaining[:] = list(remaining), []
        return result

    def _fetchmany(size):
        chunk, remaining[:] = remaining[:size], remaining[size:]
        return chunk

    cur.fetchone.side_effect = _fetchone
    cur.fetchall.side_effect = _fetchall
    cur.fetchmany.side_effect = _fetchmany
    return cur


class TestResult:
    def test_keys(self):
        cur = _mock_cursor([(1,)], ["id"])
        assert Result(cur).keys() == ["id"]

    def test_fetchall(self):
        cur = _mock_cursor([(1, "a"), (2, "b")], ["id", "v"])
        rows = Result(cur).fetchall()
        assert len(rows) == 2
        assert rows[0]["v"] == "a"
        assert rows[1][0] == 2

    def test_fetchone(self):
        cur = _mock_cursor([(7,)], ["n"])
        row = Result(cur).fetchone()
        assert row is not None
        assert row[0] == 7

    def test_fetchone_empty(self):
        cur = _mock_cursor([], ["n"])
        assert Result(cur).fetchone() is None

    def test_scalar(self):
        cur = _mock_cursor([(99,)], ["x"])
        assert Result(cur).scalar() == 99

    def test_scalar_empty(self):
        cur = _mock_cursor([], ["x"])
        assert Result(cur).scalar() is None

    def test_scalar_one(self):
        cur = _mock_cursor([(5,)], ["x"])
        assert Result(cur).scalar_one() == 5

    def test_scalar_one_no_rows(self):
        cur = _mock_cursor([], ["x"])
        with pytest.raises(NoResultFound):
            Result(cur).scalar_one()

    def test_scalar_one_multiple(self):
        cur = _mock_cursor([(1,), (2,)], ["x"])
        with pytest.raises(MultipleResultsFound):
            Result(cur).scalar_one()

    def test_scalar_one_or_none(self):
        cur = _mock_cursor([], ["x"])
        assert Result(cur).scalar_one_or_none() is None

    def test_mappings(self):
        cur = _mock_cursor([(1, "a")], ["id", "v"])
        assert Result(cur).mappings() == [{"id": 1, "v": "a"}]

    def test_one(self):
        cur = _mock_cursor([(3, "c")], ["id", "v"])
        row = Result(cur).one()
        assert row["v"] == "c"

    def test_one_no_rows(self):
        cur = _mock_cursor([], ["id"])
        with pytest.raises(NoResultFound):
            Result(cur).one()

    def test_iteration(self):
        cur = _mock_cursor([(1,), (2,), (3,)], ["n"])
        values = [row[0] for row in Result(cur)]
        assert values == [1, 2, 3]

    def test_rowcount(self):
        cur = _mock_cursor([(1,)], ["n"])
        assert Result(cur).rowcount == 1

    def test_no_description_dml(self):
        cur = MagicMock()
        cur.description = None
        cur.rowcount = 3
        result = Result(cur)
        assert result.keys() == []
        assert result.rowcount == 3


# ── Connection ────────────────────────────────────────────────────────────────

class TestConnection:
    def _conn_with_rows(self, rows, col_names):
        raw = MagicMock()
        cursor = _mock_cursor(rows, col_names)
        raw.cursor.return_value = cursor
        return Connection(raw), raw

    def test_execute_returns_result(self):
        conn, _ = self._conn_with_rows([(1,)], ["n"])
        result = conn.execute("SELECT 1")
        assert isinstance(result, Result)
        assert result.scalar() == 1

    def test_execute_with_params(self):
        conn, raw = self._conn_with_rows([(42,)], ["v"])
        conn.execute("SELECT %s", (42,))
        raw.cursor.return_value.execute.assert_called_once_with("SELECT %s", (42,))

    def test_commit(self):
        conn, raw = self._conn_with_rows([], [])
        conn.commit()
        raw.commit.assert_called_once()

    def test_rollback(self):
        conn, raw = self._conn_with_rows([], [])
        conn.rollback()
        raw.rollback.assert_called_once()

    def test_raw(self):
        conn, raw = self._conn_with_rows([], [])
        assert conn.raw is raw


# ── text() ────────────────────────────────────────────────────────────────────

def test_text_passthrough():
    sql = "SELECT 1"
    assert text(sql) is sql


# ── DBAPIPool.connect() / .begin() ────────────────────────────────────────────

class TestPoolConnectBegin:
    def _pool(self, rows, col_names):
        import psycopg2
        from forgedb.dbkit import DBAPIPool
        from forgedb.core import local_secrets as lsec
        pytest.importorskip("psycopg2")

        secret = lsec.read("png-testing", "robert-lee-pg-16--native-1778687039")
        if secret is None:
            pytest.skip("pg secret not found")

        pool = DBAPIPool(
            creator=lambda: psycopg2.connect(
                host=secret["host_fqdn"], port=secret["port"],
                user=secret["user"], password=secret["password"],
                dbname=secret["catalog"], sslmode="disable",
            ),
            pool_size=1,
        )
        return pool

    def test_connect_select(self):
        from forgedb.dbkit import text
        import psycopg2
        from forgedb.core import local_secrets as lsec
        pytest.importorskip("psycopg2")

        secret = lsec.read("png-testing", "robert-lee-pg-16--native-1778687039")
        if secret is None:
            pytest.skip("pg secret not found")

        from forgedb.dbkit import DBAPIPool
        pool = DBAPIPool(
            creator=lambda: psycopg2.connect(
                host=secret["host_fqdn"], port=int(secret["port"]),
                user=secret["user"], password=secret["password"],
                dbname=secret["catalog"], sslmode="disable",
            ),
            pool_size=1,
        )
        try:
            with pool.connect() as conn:
                result = conn.execute(text("SELECT 1 AS n"))
                assert result.scalar() == 1
                assert result.keys() == ["n"]
        finally:
            pool.dispose()

    def test_begin_autocommit(self):
        from forgedb.dbkit import text
        import psycopg2
        from forgedb.core import local_secrets as lsec
        pytest.importorskip("psycopg2")

        secret = lsec.read("png-testing", "robert-lee-pg-16--native-1778687039")
        if secret is None:
            pytest.skip("pg secret not found")

        from forgedb.dbkit import DBAPIPool
        pool = DBAPIPool(
            creator=lambda: psycopg2.connect(
                host=secret["host_fqdn"], port=int(secret["port"]),
                user=secret["user"], password=secret["password"],
                dbname=secret["catalog"], sslmode="disable",
            ),
            pool_size=1,
        )
        try:
            with pool.begin() as conn:
                row = conn.execute(
                    text("SELECT current_timestamp::text AS ts")
                ).one()
                assert row["ts"]   # non-empty timestamp string
        finally:
            pool.dispose()

    def test_begin_rollback_on_error(self):
        from forgedb.dbkit import text
        import psycopg2
        from forgedb.core import local_secrets as lsec
        pytest.importorskip("psycopg2")

        secret = lsec.read("png-testing", "robert-lee-pg-16--native-1778687039")
        if secret is None:
            pytest.skip("pg secret not found")

        from forgedb.dbkit import DBAPIPool
        pool = DBAPIPool(
            creator=lambda: psycopg2.connect(
                host=secret["host_fqdn"], port=int(secret["port"]),
                user=secret["user"], password=secret["password"],
                dbname=secret["catalog"], sslmode="disable",
            ),
            pool_size=1,
        )
        try:
            with pytest.raises(ZeroDivisionError):
                with pool.begin() as conn:  # noqa: F841
                    raise ZeroDivisionError("test rollback")
            # pool is still usable after rollback
            with pool.connect() as conn:
                assert conn.execute(text("SELECT 1")).scalar() == 1
                conn.commit()
        finally:
            pool.dispose()

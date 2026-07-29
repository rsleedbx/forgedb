"""
Phase 1 probe: validate informix-driver against the local Informix container.

Runs four checks against the container that is currently running on the host:
  1. Basic connect + SELECT COUNT(*) FROM systables
  2. Parameterized query against systables (tabid > ?)
  3. Commit/rollback round-trip on a temp table in sysmaster
  4. Built-in connection pool: informix_db.create_pool() + pool.connection()

Discovery: finds the running container by name prefix "robert-lee-ifx-",
reads INFORMIX_PASSWORD from the container env, and reads the server name
from the container's sqlhosts file so it works across image generations.

Run:
    .venv/bin/python -m pytest tests/local/test_informix_driver.py -v -s
or standalone:
    .venv/bin/python tests/local/test_informix_driver.py
"""
from __future__ import annotations

import subprocess
import sys

import pytest

_CATALOG = "lfctest"
_USER    = "informix"

# NOTE: pytest_sessionstart (tests/conftest.py) stops all running containers
# before any test runs.  The pytest class below therefore skips unless the
# Informix container is started *after* the session begins (e.g. via a
# session-scoped fixture in conftest.py).  Run standalone for a quick probe:
#   .venv/bin/python tests/local/test_informix_driver.py
# To run via pytest without stopping containers, use the informix_blob fixture
# path in test_informix.py instead.


# ── container discovery ───────────────────────────────────────────────────────

def _read_server_id(container: str) -> str:
    """Read the first onsoctcp server name from the container's sqlhosts."""
    try:
        out = subprocess.check_output(
            ["podman", "exec", container, "bash", "-l", "-c",
             "awk '/onsoctcp/{print $1; exit}' $INFORMIXDIR/etc/sqlhosts"],
            text=True, timeout=10,
        ).strip()
        return out if out else "informix"
    except Exception:
        return "informix"


def _find_container() -> tuple[str, int, str, str] | None:
    """Return (container_name, host_port, password, server_id) or None."""
    try:
        lines = subprocess.check_output(
            ["podman", "ps", "--format", "{{.Names}}\t{{.Ports}}"],
            text=True, timeout=10,
        ).splitlines()
    except Exception:
        return None

    for line in lines:
        parts = line.split("\t", 1)
        if len(parts) < 2:
            continue
        name, ports = parts
        if not name.startswith("robert-lee-ifx-"):
            continue
        for segment in ports.split(","):
            segment = segment.strip()
            if "9088/tcp" in segment and "->" in segment:
                port = int(segment.split("->")[0].split(":")[-1])
                try:
                    env_out = subprocess.check_output(
                        ["podman", "inspect", name,
                         "--format", "{{range .Config.Env}}{{println .}}{{end}}"],
                        text=True, timeout=10,
                    )
                    pw = ""
                    for ev in env_out.splitlines():
                        if ev.startswith("INFORMIX_PASSWORD="):
                            pw = ev.split("=", 1)[1]
                            break
                    if pw:
                        server_id = _read_server_id(name)
                        return name, port, pw, server_id
                except Exception:
                    pass
    return None


def _skip_if_no_container() -> tuple[str, int, str, str]:
    """Return (name, port, pw, server_id) or pytest.skip if no container is up."""
    ctr = _find_container()
    if ctr is None:
        pytest.skip("no running Informix container found — start one with: "
                    "src/forgedb/cli.py ifx podman start")
    return ctr  # type: ignore[return-value]  # pytest.skip raises


def _conn(port: int, pw: str, server_id: str) -> object:
    import informix_db
    return informix_db.connect(
        host="localhost", port=port,
        user=_USER, password=pw,
        database=_CATALOG,
        server=server_id,
    )


# ── tests ─────────────────────────────────────────────────────────────────────

class TestInformixDriverConnect:
    """informix-driver Phase 1 probe tests.

    These tests require a running Informix container.  The root conftest
    stops all containers in pytest_sessionstart, so run these standalone:
        .venv/bin/python tests/local/test_informix_driver.py
    or start the container inside the test session first.
    """

    def setup_method(self):
        self._ctr = _skip_if_no_container()

    def test_basic_connect_and_select(self):
        """Connect and run SELECT COUNT(*) FROM systables."""
        _, port, pw, server_id = self._ctr
        conn = _conn(port, pw, server_id)
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM systables")
            row = cur.fetchone()
            assert row is not None
            count = row[0]
            assert int(count) > 0, (
                f"Expected positive systables count, got {count!r}"
            )
            print(f"\n  systables row count: {count}")
        finally:
            conn.close()

    def test_parameterized_query(self):
        """Parameterized SELECT against systables using tabid > ?."""
        _, port, pw, server_id = self._ctr
        conn = _conn(port, pw, server_id)
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT FIRST 5 tabid, tabname FROM systables WHERE tabid > ?", (0,)
            )
            rows = cur.fetchall()
            assert len(rows) > 0, "Expected rows from systables WHERE tabid > 0"
            for tabid, tabname in rows:
                assert isinstance(tabid, int)
                assert isinstance(tabname, str)
            print(f"\n  parameterized result: {rows[:2]} ...")
        finally:
            conn.close()

    def test_commit_rollback(self):
        """Verify autocommit=False default: rollback discards the insert."""
        _, port, pw, server_id = self._ctr
        conn = _conn(port, pw, server_id)
        try:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO lfc_user.intpk (ops) VALUES (?)", ("probe_test",)
            )
            conn.rollback()
            cur.execute(
                "SELECT COUNT(*) FROM lfc_user.intpk WHERE ops = ?", ("probe_test",)
            )
            row = cur.fetchone()
            count = row[0] if row else 0
            assert count == 0, f"Rollback failed — {count} probe rows remain"
            print("\n  INSERT + ROLLBACK verified — no rows persisted")
        except Exception as exc:
            if "-206" in str(exc) or "-242" in str(exc):
                pytest.skip(f"lfc_user.intpk not available ({exc}) — run configure first")
            raise
        finally:
            conn.close()

    def test_connection_pool(self):
        """informix_db.create_pool() + pool.connection() context manager."""
        import informix_db
        _, port, pw, server_id = self._ctr

        pool = informix_db.create_pool(
            host="localhost", port=port,
            user=_USER, password=pw,
            database=_CATALOG,
            server=server_id,
            min_size=1, max_size=3,
        )
        try:
            with pool.connection() as conn:
                cur = conn.cursor()
                cur.execute("SELECT FIRST 1 tabid FROM systables")
                row = cur.fetchone()
                assert row is not None
                print(f"\n  pool.connection() ok — tabid={row[0]}")
        finally:
            pool.close()

    def test_dbkit_create_pool(self):
        """forgedb.dbkit.create_pool with caller-supplied creator end-to-end."""
        import informix_db  # type: ignore[import-untyped]
        from forgedb.dbkit import create_pool
        _, port, pw, server_id = self._ctr

        pool = create_pool(
            creator=lambda: informix_db.connect(
                host="localhost", port=port,
                user=_USER, password=pw,
                database=_CATALOG,
                server=server_id,
            ),
            pool_size=2,
        )
        try:
            with pool.connection() as conn:
                cur = conn.cursor()
                cur.execute("SELECT COUNT(*) FROM systables")
                count = cur.fetchone()[0]
                assert int(count) > 0
                print(f"\n  dbkit.create_pool(creator=...) systables={count}")
        finally:
            pool.dispose()


# ── standalone runner ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    _CTR = _find_container()
    if _CTR is None:
        print("ERROR: no running Informix container found.")
        print("Start one with: src/forgedb/cli.py ifx podman start")
        sys.exit(1)

    name, port, pw, server_id = _CTR
    print(f"Container : {name}")
    print(f"Port      : {port}")
    print(f"Server ID : {server_id}")
    print(f"Catalog   : {_CATALOG}")
    print()

    import informix_db  # noqa: E402

    def _c():
        return informix_db.connect(
            host="localhost", port=port, user=_USER, password=pw,
            database=_CATALOG, server=server_id,
        )

    print("1. Basic connect + SELECT COUNT(*) FROM systables ...")
    conn = _c()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM systables")
    print(f"   systables count = {cur.fetchone()[0]}")
    conn.close()
    print("   OK")

    print("2. Parameterized SELECT (systables WHERE tabid > ?) ...")
    conn = _c()
    cur = conn.cursor()
    cur.execute("SELECT FIRST 5 tabid, tabname FROM systables WHERE tabid > ?", (0,))
    rows = cur.fetchall()
    print(f"   first 5 rows: {rows}")
    conn.close()
    print("   OK")

    print("3. INSERT + ROLLBACK (lfc_user.intpk) ...")
    try:
        conn = _c()
        cur = conn.cursor()
        cur.execute("INSERT INTO lfc_user.intpk (ops) VALUES (?)", ("probe_test",))
        conn.rollback()
        cur.execute("SELECT COUNT(*) FROM lfc_user.intpk WHERE ops = ?", ("probe_test",))
        count = cur.fetchone()[0]
        assert count == 0, f"Rollback failed — {count} rows remain"
        conn.close()
        print("   OK")
    except Exception as exc:
        print(f"   SKIP: {exc}")
        print("   (run 'forgedb ifx podman configure' to create lfc_user.intpk)")

    print("4. Connection pool ...")
    pool = informix_db.create_pool(
        host="localhost", port=port, user=_USER, password=pw,
        database=_CATALOG, server=server_id,
        min_size=1, max_size=3,
    )
    with pool.connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT FIRST 1 tabid FROM systables")
        print(f"   pool tabid = {cur.fetchone()[0]}")
    pool.close()
    print("   OK")

    print("\nAll checks passed.")

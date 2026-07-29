"""
forgedb.dbkit._fmt — shared query execution and text-report formatting.

Imported by both ``forgedb.dbkit.audit`` and ``forgedb.dbkit.repl`` so that
neither package duplicates these primitives.
"""
from __future__ import annotations

from typing import Any


def query(conn: Any, sql: str, params: tuple | dict = ()) -> list[dict]:
    """Execute *sql* on a raw DBAPI-2 *conn* and return rows as ``list[dict]``."""
    cur = conn.cursor()
    if params:
        cur.execute(sql, params)
    else:
        cur.execute(sql)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def section(title: str) -> None:
    print(f"\n{'─' * 64}")
    print(f"  {title}")
    print('─' * 64)


def flag(label: str, rows: list[dict], cols: list[str]) -> None:  # noqa: ARG001
    """Print *rows* as a fixed-width table with *cols* as headers."""
    if not rows:
        print("  ✓  none")
        return
    col_w = 28
    print("  " + "  ".join(f"{c:<{col_w}}" for c in cols))
    print("  " + "  ".join("-" * col_w for _ in cols))
    for r in rows:
        print("  " + "  ".join(f"{str(r.get(c, '')):<{col_w}}" for c in cols))

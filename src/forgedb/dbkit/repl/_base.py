"""
forgedb.dbkit.repl._base — replication report helpers.

Low-level formatting (``query``, ``section``, ``flag``) is re-exported from
``forgedb.dbkit._fmt`` so engine modules need only one import.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from forgedb.dbkit._fmt import flag, query, section  # noqa: F401 — re-exported

__all__ = ["query", "section", "flag", "repl_header", "repl_summary"]


def repl_header(host: str = "", engine: str = "") -> str:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    label = f"{engine.upper()} " if engine else ""
    print(f"\n{'=' * 64}")
    print(f"  {label}Replication Status — {now}")
    if host:
        print(f"  Host: {host}")
    print(f"{'=' * 64}")
    return now


def repl_summary(results: dict[str, list[dict]], *, always_show: set[str]) -> None:
    findings = {k: v for k, v in results.items() if v and k not in always_show}
    print(f"\n{'=' * 64}")
    if findings:
        print("  SUMMARY — items requiring attention:")
        for name, rows in findings.items():
            print(f"    ⚠  {name}: {len(rows)} row(s)")
    else:
        print("  SUMMARY — no replication issues found")
    print(f"{'=' * 64}\n")


# Typed alias for engine module signatures.
_Conn = Any

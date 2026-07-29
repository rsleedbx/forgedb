"""
forgedb.dbkit.audit._base — audit report helpers.

Low-level formatting (``query``, ``section``, ``flag``) lives in
``forgedb.dbkit._fmt`` and is re-exported here so engine modules only need
one import line.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from forgedb.dbkit._fmt import flag, query, section  # noqa: F401 — re-exported

__all__ = ["query", "section", "flag", "audit_header", "audit_summary"]


def audit_header(host: str = "") -> str:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"\n{'=' * 64}")
    print(f"  Database Security Audit — {now}")
    if host:
        print(f"  Host: {host}")
    print(f"{'=' * 64}")
    return now


def audit_summary(results: dict[str, list[dict]], *, always_show: set[str]) -> None:
    flags = {k: v for k, v in results.items() if v and k not in always_show}
    suspicious = [r for r in results.get("dba_logins", []) if r.get("suspicious")]
    print(f"\n{'=' * 64}")
    if flags or suspicious:
        print("  SUMMARY — findings requiring review:")
        if suspicious:
            print(f"    !! dba_logins: {len(suspicious)} privileged user(s) from external IP")
        for name, rows in flags.items():
            if name == "dba_logins":
                continue
            print(f"    ⚠  {name}: {len(rows)} row(s)")
    else:
        print("  SUMMARY — no suspicious findings")
    print(f"{'=' * 64}\n")


# Keep a typed alias so engine modules can annotate without importing _fmt directly.
_Conn = Any

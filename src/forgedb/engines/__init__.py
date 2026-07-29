"""forgedb.engines - database engine profiles + post-provision configurators.

Each engine subpackage exports:
    PROFILE  - an EngineProfile instance with all engine-specific constants
    configure(scope, host, port, admin_user, admin_pw, ...)
                                   -> dict   (v2 LfcCredential conn_blob)

Engine layout:
    engines/<engine>/__init__.py   - re-exports PROFILE, configure
    engines/<engine>/profile.py    - EngineProfile + cloud-recipe dicts
    engines/<engine>/configure.py  - SQL DDL + LFC user / table / CDC setup

Providers consume PROFILE for everything that varies by engine; the rest is
runtime-shared in providers/<cloud>.py.
"""
from __future__ import annotations

from forgedb.engines.base import EngineProfile

__all__ = ["EngineProfile", "PROFILES", "get_profile"]


_ALIASES: dict[str, str] = {
    "postgresql": "postgres",
    "mssql":      "sqlserver",
}


def get_profile(engine: str) -> EngineProfile:
    """Return the EngineProfile for a registered engine name.

    Accepts canonical blob db_type values (e.g. 'postgresql') as well as the
    shorter profile keys (e.g. 'postgres').
    """
    return PROFILES[_ALIASES.get(engine, engine)]


def _load_profiles() -> dict[str, EngineProfile]:
    """Load every engine profile lazily so missing optional drivers don't crash imports."""
    out: dict[str, EngineProfile] = {}
    for name in ("mysql", "postgres", "sqlserver", "oracle",
                 "db2", "informix", "mariadb", "mongodb",
                 "spark", "spark_uc"):
        try:
            mod = __import__(f"forgedb.engines.{name}", fromlist=["PROFILE"])
            out[name] = mod.PROFILE
        except Exception:
            pass
    return out


PROFILES: dict[str, EngineProfile] = _load_profiles()

"""
forgedb.dbkit.mongokit — Pool subclass for pymongo MongoClient connections.

Extends the generic ``Pool`` with helpers that speak the pymongo API:
``client.admin.command()``, ``client.list_database_names()``, etc.

MongoDB's ``MongoClient`` manages its own internal socket pool, so
``pool_size=1`` is the right setting — one ``MongoClient`` is enough.

Usage::

    import pymongo
    from forgedb.dbkit import MongoPool

    pool = MongoPool(
        creator=lambda: pymongo.MongoClient(
            host="localhost", port=27017,
            username="admin", password="...",
            authSource="admin", directConnection=True,
        ),
        pool_size=1,
        validate_period=0,
        test_connection=lambda client: client.admin.command("ping"),
    )

    pool.ping()                       # raises on failure
    dbs   = pool.list_databases()     # ["admin", "local", "lfctest"]
    cols  = pool.list_collections("lfctest")
    doc   = pool.find_one("lfctest", "intpk", {"ops": "insert"})
    count = pool.count("lfctest", "intpk")

    pool.dispose()
"""
from __future__ import annotations

from typing import Any

from .pool import Pool


class MongoPool(Pool):
    """``Pool`` subclass with pymongo ``MongoClient`` convenience helpers.

    All helpers check out one ``MongoClient`` from the pool, perform their
    operation, and return the client.  Because ``MongoClient`` is thread-safe
    and manages its own socket pool internally, ``pool_size=1`` is recommended.
    """

    def ping(self) -> None:
        """Ping the server; raises on failure."""
        with self.connection() as client:
            client.admin.command("ping")  # type: ignore[union-attr]

    def list_databases(self) -> list[str]:
        """Return all database names visible to the connected user."""
        with self.connection() as client:
            return client.list_database_names()  # type: ignore[union-attr]

    def list_collections(self, database: str) -> list[str]:
        """Return collection names in *database*."""
        with self.connection() as client:
            return client[database].list_collection_names()  # type: ignore[index]

    def find_one(self, database: str, collection: str,
                 filter: dict | None = None) -> dict[str, Any] | None:
        """Return one document matching *filter*, or ``None``."""
        with self.connection() as client:
            return client[database][collection].find_one(filter or {})  # type: ignore[index]

    def count(self, database: str, collection: str,
              filter: dict | None = None) -> int:
        """Return the number of documents matching *filter* (default: all)."""
        with self.connection() as client:
            return client[database][collection].count_documents(filter or {})  # type: ignore[index]

    def command(self, database: str, cmd: str | dict, **kwargs: Any) -> dict:
        """Run a raw database command and return the result document."""
        with self.connection() as client:
            return client[database].command(cmd, **kwargs)  # type: ignore[union-attr]

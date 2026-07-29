"""
Post-provision PostgreSQL setup for LakeFlow Connect.

Creates LFC users, schema, intpk/dtix tables and sets replica identity.
Idempotent: safe to re-run.
"""
from __future__ import annotations

from typing import Any

import psycopg2  # type: ignore[import-untyped]

from forgedb.core import local_secrets as lsec
from forgedb.core.blob import make_lfc_conn_blob
from forgedb.core.net_probe import tcp_reachable  # noqa: F401 — re-exported for providers
from forgedb.dbkit import DBAPIPool


def _pool(host: str, port: int, user: str, password: str,
          database: str = "postgres", sslmode: str = "require"):
    """pool_size=1 — each caller reuses the same recycled connection.

    gssencmode=disable prevents macOS Kerberos from trying GSSAPI first.
    """
    return DBAPIPool(
        creator=lambda: psycopg2.connect(
            host=host, port=port, user=user, password=password,
            dbname=database, sslmode=sslmode, gssencmode="disable",
        ),
        pool_size=1,
        host=host,
        port=port,
    )


def can_connect(host: str, port: int, user: str, password: str,
                catalog: str = "postgres", sslmode: str = "require") -> bool:
    """True if SELECT 1 succeeds. Raises RuntimeError if the host isn't TCP-reachable."""
    return _pool(host, port, user, password, catalog or "postgres", sslmode).probe()


def _role_exists(pool: DBAPIPool, user: str) -> bool:
    """True if *user* exists as a PostgreSQL role in pg_roles.

    Structural catalog check — confirms the row is present in the system
    catalog, not just that the password is correct.  Used as post-create
    verification in pg_configure and as a pre-rotate guard in rotate.py.
    """
    return bool(pool.scalar(f"SELECT 1 FROM pg_roles WHERE rolname = '{user}'"))


def pg_configure(host: str, port: int, admin_user: str, admin_pw: str,
                 db: str, lfc_users: dict[str, str], sslmode: str = "require",
                 enable_postgis: bool = False) -> None:
    """lfc_users maps username -> password. The first key owns the tables so
    it can ALTER REPLICA IDENTITY.

    enable_postgis: when True, CREATE EXTENSION postgis in the target database.
    Set for local Podman containers (the entrypoint installs the postgis
    package); best-effort, so a missing package only warns.
    """
    lfc_u = next(iter(lfc_users))
    lfc_pw = lfc_users[lfc_u]

    adm  = _pool(host, port, admin_user, admin_pw, "postgres", sslmode)
    db_p = _pool(host, port, admin_user, admin_pw, db,         sslmode)

    # CREATE DATABASE cannot run inside a transaction — use autocommit.
    with adm.connection() as conn:
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db,))
        if not cur.fetchone():
            cur.execute(f'CREATE DATABASE "{db}"')
        # pgaudit is enabled via shared_preload_libraries during provisioning;
        # CREATE EXTENSION is needed per-database to activate it.
        try:
            cur.execute("CREATE EXTENSION IF NOT EXISTS pgaudit")
            print("==> pgaudit extension enabled in postgres database")
        except Exception as exc:
            print(f"    [warn] pgaudit extension not available in postgres db: {exc}")
            conn.rollback()
        conn.autocommit = False

    db_p.run("CREATE SCHEMA IF NOT EXISTS public")
    with db_p.connection() as conn:
        conn.autocommit = True
        cur = conn.cursor()
        try:
            cur.execute("CREATE EXTENSION IF NOT EXISTS pgaudit")
            print(f"==> pgaudit extension enabled in {db!r} database")
        except Exception as exc:
            print(f"    [warn] pgaudit extension not available in {db!r}: {exc}")
            conn.rollback()
        if enable_postgis:
            try:
                cur.execute("CREATE EXTENSION IF NOT EXISTS postgis")
                print(f"==> postgis extension enabled in {db!r} database")
            except Exception as exc:
                print(f"    [warn] postgis extension not available in {db!r}: {exc}")
                conn.rollback()
        conn.autocommit = False

    for user, pw in lfc_users.items():
        db_p.run_many([
            f"""DO $$ BEGIN
              IF NOT EXISTS (SELECT FROM pg_user WHERE usename = '{user}') THEN
                CREATE USER {user} PASSWORD '{pw}';
              END IF;
            END $$;""",
            f"ALTER USER {user} WITH PASSWORD '{pw}'",
            f'GRANT CONNECT ON DATABASE "{db}" TO {user}',
            f'GRANT ALL PRIVILEGES ON DATABASE "{db}" TO {user}',
        ])
        # ALTER ROLE WITH REPLICATION requires superuser on Azure/GCP/local;
        # on AWS RDS the admin is not superuser -> GRANT rds_replication.
        with adm.connection() as conn:
            cur = conn.cursor()
            try:
                cur.execute(f"ALTER ROLE {user} WITH REPLICATION")
                conn.commit()
            except Exception:
                conn.rollback()
                cur.execute(f"GRANT rds_replication TO {user}")
                conn.commit()
        db_p.run_many([
            f"GRANT USAGE, CREATE ON SCHEMA public TO {user}",
            f"GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE"
            f" ON ALL TABLES IN SCHEMA public TO {user}",
            f"ALTER DEFAULT PRIVILEGES IN SCHEMA public"
            f" GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON TABLES TO {user}",
        ])
        if not _role_exists(db_p, user):
            raise RuntimeError(
                f"[pg-configure] ROLE '{user}' not found after creation"
            )
        _pool(host, port, user, pw, db, sslmode).scalar("SELECT 1")
        print(f"==> User '{user}' created/updated and verified")

    # Transfer pre-existing table ownership to lfc_u so it can ALTER REPLICA IDENTITY.
    db_p.run(f"""
        DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_tables WHERE schemaname='public' AND tablename='intpk') THEN
            EXECUTE 'ALTER TABLE public.intpk OWNER TO {lfc_u}';
          END IF;
          IF EXISTS (SELECT FROM pg_tables WHERE schemaname='public' AND tablename='dtix') THEN
            EXECUTE 'ALTER TABLE public.dtix OWNER TO {lfc_u}';
          END IF;
        END $$;
    """)

    lfc_p = _pool(host, port, lfc_u, lfc_pw, db, sslmode)
    lfc_p.run_many([
        """CREATE TABLE IF NOT EXISTS public.intpk (
              pk  SERIAL PRIMARY KEY,
              dt  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
              ops VARCHAR(255) DEFAULT 'insert'
           )""",
        """CREATE TABLE IF NOT EXISTS public.dtix (
              pk  BIGINT,
              dt  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
              ops VARCHAR(255) DEFAULT 'insert'
           )""",
        "CREATE INDEX IF NOT EXISTS idx_dt ON public.intpk (dt)",
        "CREATE INDEX IF NOT EXISTS idx_dt ON public.dtix  (dt)",
    ])
    print("==> Tables 'intpk' and 'dtix' ready (idx_dt ensured)")

    _intpk_count = lfc_p.scalar("SELECT COUNT(*) FROM public.intpk")
    if not _intpk_count:
        lfc_p.run("INSERT INTO public.intpk (dt) VALUES "
                  + ", ".join(["(NOW())"] * 10))
        print("==> Seeded 10 rows into 'intpk'")
    else:
        print(f"==> 'intpk' already has {_intpk_count} rows - skipping seed")

    _dtix_count = lfc_p.scalar("SELECT COUNT(*) FROM public.dtix")
    if not _dtix_count:
        lfc_p.run("INSERT INTO public.dtix (pk, dt) VALUES "
                  + ", ".join([f"({i}, NOW())" for i in range(1, 11)]))
        print("==> Seeded 10 rows into 'dtix'")
    else:
        print(f"==> 'dtix' already has {_dtix_count} rows - skipping seed")

    lfc_p.run_many([
        "ALTER TABLE public.intpk REPLICA IDENTITY DEFAULT",
        "ALTER TABLE public.dtix  REPLICA IDENTITY FULL",
    ])
    print("==> Replication identity set (intpk=DEFAULT, dtix=FULL)")

    adm.dispose()
    db_p.dispose()
    lfc_p.dispose()


def configure(
    scope: str,
    host: str,
    port: int,
    admin_user: str,
    admin_pw: str,
    db: str,
    server_name: str,
    access_type: str,
    cloud_provider: str,
    cloud_location: str,
    sslmode: str = "require",
    configure_host: str = "",
    service: str = "pg",
    **extra: Any,
) -> dict:
    """Configure PostgreSQL for LFC and return a v2 LfcCredential conn_blob."""
    lfc_pws = lsec.materialize_lfc_passwords(scope, server_name)
    # PostGIS is installed in the local Podman image's entrypoint; cloud
    # Postgres images don't carry the package, so only enable it locally.
    pg_configure(configure_host or host, port, admin_user, admin_pw, db, lfc_pws,
                 sslmode=sslmode, enable_postgis=(cloud_provider == "local"))
    return make_lfc_conn_blob(
        host, port, "postgresql", db, "public", "logical_replication",
        access_type, cloud_provider, cloud_location,
        admin_user, admin_pw, "postgres", server_name, lfc_pws,
        service=service,
        sslmode=sslmode,
        **extra,
    )

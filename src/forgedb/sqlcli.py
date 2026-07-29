#!/usr/bin/env python3
"""
forgedb sqlcli — open an interactive DB session from a local secret.

Four connection modes (default: python):

  python (default) — Python REPL: pure-Python DBAPI connection + pandas display,
                     no external client required.  Works for all DBAPI engines.
  --sqlit          — sqlit-tui (the old default; useful when pandas is not installed)
  --cli            — native host client (mysql / psql / sqlcmd / sqlplus / db2)
  --container      — podman exec into the running local container

Usage:
    forgedb connect <key>                         # python REPL (default)
    forgedb connect <key> --ping 1                # one-shot connectivity check (prints 1)
    forgedb connect <container_name> --ping 1     # resolves podman_container → secret
    forgedb connect <vm-name> --ping 1            # SSH printf on VM blob
    forgedb sqlcli <key> --sqlit                 # sqlit-tui
    forgedb sqlcli <key> --cli                   # native host client
    forgedb sqlcli <key> --container             # container exec
    forgedb sqlcli <key> --dba                   # DBA credentials, any mode
    forgedb sqlcli <key> lfc_user_public         # named user from secret
    forgedb sqlcli <key> --scope my-scope
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Literal
from urllib.parse import quote_plus

import typer  # used only for _require/_resolve_named_user error exits

from forgedb.cloudkit import arm_client, aws_session, cidr_is_covered, gcp_client, my_public_ip
from forgedb.cloudkit import load_settings
from forgedb.core import local_secrets as lsec
from forgedb.core.blob import blob_cloud, blob_extra

ConnectMode = Literal["python", "sqlit", "cli", "container"]

# Cheapest alive check per engine (shared with tests/sqlcli/test_connect_all.py).
_PING_SQL: dict[str, str] = {
    "mysql":      "SELECT 1",
    "mariadb":    "SELECT 1",
    "postgresql": "SELECT 1",
    "postgres":   "SELECT 1",
    "sqlserver":  "SELECT 1",
    "db2":        "SELECT 1 FROM SYSIBM.SYSDUMMY1",
    "oracle":     "SELECT 1 FROM DUAL",
    "informix":   "SELECT 1 FROM SYSTABLES WHERE TABID = 1",
    "spark":      "SELECT 1",
}

_DEFAULT_CATALOG: dict[str, str] = {
    "mysql": "mysql", "postgresql": "postgres", "sqlserver": "master",
    # oracle omitted: catalog (PDB service) is always in the secret blob and
    # varies by version (XEPDB1, FREEPDB1, ORCLPDB1).  Omitting here causes
    # _DEFAULT_CATALOG.get("oracle", secret["catalog"]) to use secret["catalog"].
    "db2": "BLUDB", "mariadb": "mysql",
    "mongodb": "admin", "informix": "sysmaster",
}
_DEFAULT_PORT: dict[str, int] = {
    "mysql": 3306, "postgresql": 5432, "sqlserver": 1433,
    "oracle": 1521, "db2": 50000, "mariadb": 3306,
    "mongodb": 27017, "informix": 9088, "spark": 10000,
}


def _default_scope(profile: str | None = None) -> str:
    try:
        from forgedb.core.state import resolve_local_scope
        return resolve_local_scope(load_settings(profile))
    except Exception:
        return os.getenv("FORGEDB_SECRET_SCOPE", "forgedb")


# ── Secret loading ─────────────────────────────────────────────────────────────

def _load_secret(key: str, scope: str) -> dict:
    resolved = lsec.resolve(scope, key)
    if resolved is None:
        raise SystemExit(
            f"Secret '{key}' not found in local store (scope '{scope}').\n"
            "Provision it first with:  forgedb <engine> <cloud> setup"
        )
    _name, data = resolved
    if not isinstance(data, dict):
        raise ValueError(f"Secret '{key}' is not a JSON object — got: {str(data)[:80]!r}")
    return data


def _resolve_named_user(secret: dict, username: str) -> tuple[str, str, str]:
    nested = secret.get("users", {})
    if username in nested:
        u = nested[username]
        return username, u["password"], u.get("catalog", secret.get("catalog", ""))
    pw = secret.get(f"users__{username}__password", "")
    if pw:
        cat = secret.get(f"users__{username}__catalog", secret.get("catalog", ""))
        return username, pw, cat
    available = list(nested) or [
        k[7:].removesuffix("__password")
        for k in secret if k.startswith("users__") and k.endswith("__password")
    ]
    typer.echo(f"error: user '{username}' not found — available: {available}", err=True)
    raise typer.Exit(1)


# ── Firewall ───────────────────────────────────────────────────────────────────

def _detect_cloud(host: str, secret: dict) -> str:
    cloud = blob_cloud(secret)
    if provider := cloud.get("provider"):
        return provider.casefold()
    if host.endswith((".mysql.database.azure.com", ".postgres.database.azure.com",
                      ".database.windows.net")):
        return "azure"
    if host.endswith(".rds.amazonaws.com"):
        return "aws"
    if cloud.get("project") or blob_extra(secret, "gcp_instance"):
        return "gcp"
    return "unknown"


def _firewall_azure(db_type: str, host: str, secret: dict, ip: str) -> None:
    # MI public endpoints: <name>.public.<hash>.database.windows.net
    # MI uses NSG rules (set during provision) — no firewallRules API exists for MI.
    if db_type == "sqlserver" and ".public." in host:
        print("    [firewall] Azure SQL MI — access via NSG (set during setup), skipping firewallRules API")
        return
    cloud = blob_cloud(secret)
    rg  = cloud.get("resource_group") or os.getenv("RESOURCE_GROUP", "")
    sub = cloud.get("subscription_id") or os.getenv("SUBSCRIPTION_ID", "")
    if not rg or not sub:
        print("    [firewall] cloud.resource_group/subscription_id not in blob — skipping", file=sys.stderr)
        return
    provider, api_ver = {
        "mysql":      ("Microsoft.DBforMySQL/flexibleServers",     "2023-12-30"),
        "postgresql": ("Microsoft.DBforPostgreSQL/flexibleServers", "2023-06-01-preview"),
        "sqlserver":  ("Microsoft.Sql/servers",                     "2023-08-01-preview"),
    }.get(db_type, (None, None))
    if not provider:
        return
    srv = secret.get("server_name") or {
        "mysql":      host.removesuffix(".mysql.database.azure.com"),
        "postgresql": host.removesuffix(".postgres.database.azure.com"),
        "sqlserver":  host.removesuffix(".database.windows.net"),
    }.get(db_type, "")
    my_cidr = f"{ip}/32"
    rules_base = (f"/subscriptions/{sub}/resourceGroups/{rg}/providers"
                  f"/{provider}/{srv}/firewallRules")
    av = {"api-version": api_ver}
    with arm_client() as arm:
        # Skip adding if an existing rule already covers this IP
        existing_rules = arm.get(rules_base, params=av)
        if existing_rules.is_success:
            from forgedb.clouds.azure.arm import _fw_rule_to_cidr
            existing_cidrs = [
                c for r in existing_rules.json().get("value", [])
                if (c := _fw_rule_to_cidr(r.get("properties", {})))
            ]
            if cidr_is_covered(my_cidr, existing_cidrs):
                print(f"    [firewall] {my_cidr} already covered by existing Azure rule — skipping")
                return
        rule = f"my-ip-{date.today():%Y%m%d}"
        arm.put(f"{rules_base}/{rule}",
                json={"properties": {"startIpAddress": ip, "endIpAddress": ip}},
                params=av).raise_for_status()
    print(f"==> Firewall rule '{rule}' ({ip}) set on {srv}")


def _firewall_gcp(secret: dict, ip: str) -> None:
    cloud    = blob_cloud(secret)
    project  = cloud.get("project") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
    instance = blob_extra(secret, "gcp_instance") or secret.get("server_name", "")
    if not project or not instance:
        print("    [firewall] cloud.project/gcp_instance not in blob — skipping", file=sys.stderr)
        return
    cidr = f"{ip}/32"
    base = (f"https://sqladmin.googleapis.com/sql/v1beta4"
            f"/projects/{project}/instances/{instance}")
    with gcp_client() as gcp:
        existing = (gcp.get(base).raise_for_status().json()
                    .get("settings", {}).get("ipConfiguration", {})
                    .get("authorizedNetworks", []))
        existing_cidrs = [n["value"] for n in existing if n.get("value")]
        if cidr_is_covered(cidr, existing_cidrs):
            print(f"    [firewall] {cidr} already covered by existing authorized network — skipping")
            return
        networks = existing + [{"value": cidr, "name": f"my-ip-{date.today():%Y%m%d}"}]
        gcp.patch(base, json={"settings": {"ipConfiguration":
                                           {"authorizedNetworks": networks}}}).raise_for_status()
    print(f"==> Added {cidr} to Cloud SQL authorized networks for {instance}")


def _firewall_aws(secret: dict, ip: str) -> None:
    cloud   = blob_cloud(secret)
    instance_id = secret.get("server_name", "")
    region      = (cloud.get("region")
                   or cloud.get("location")
                   or os.getenv("AWS_DEFAULT_REGION", ""))
    if not instance_id or not region:
        print("    [firewall] server_name/cloud.region not in blob — skipping", file=sys.stderr)
        return
    from botocore.exceptions import ClientError
    session = aws_session()
    ec2 = session.client("ec2", region_name=region)
    db  = session.client("rds", region_name=region).describe_db_instances(
              DBInstanceIdentifier=instance_id)["DBInstances"][0]
    sg_id = db["VpcSecurityGroups"][0]["VpcSecurityGroupId"]
    port  = db["Endpoint"]["Port"]
    cidr  = f"{ip}/32"
    # Skip adding /32 if an existing SG rule already covers this IP
    sg = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    existing_cidrs = [
        r["CidrIp"]
        for perm in sg.get("IpPermissions", [])
        if perm.get("IpProtocol") == "tcp"
        and perm.get("FromPort") == port
        for r in perm.get("IpRanges", [])
        if r.get("CidrIp")
    ]
    if cidr_is_covered(cidr, existing_cidrs):
        print(f"    [firewall] {cidr} already covered by existing SG rule — skipping")
        return
    try:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                            "IpRanges": [{"CidrIp": cidr,
                                          "Description": f"my-ip-{date.today():%Y%m%d}"}]}])
        print(f"==> Added {cidr} to SG {sg_id} port {port} for {instance_id}")
    except ClientError as e:
        if e.response["Error"]["Code"] == "InvalidPermission.Duplicate":
            print(f"    [firewall] {cidr} already in SG {sg_id} — skipping")
        else:
            raise


def _ensure_firewall(db_type: str, host: str, secret: dict) -> None:
    if host in ("localhost", "127.0.0.1") or secret.get("access_type") == "local":
        return
    if secret.get("access_type") == "vm":
        print("    [firewall] VM database — skipping managed-service firewall", file=sys.stderr)
        return
    try:
        ip = my_public_ip()
    except Exception:
        print("    [firewall] could not determine public IP — skipping", file=sys.stderr)
        return
    cloud = _detect_cloud(host, secret)
    print(f"==> Ensuring firewall allows my IP ({ip}) — cloud={cloud} ...")
    if cloud == "azure":
        _firewall_azure(db_type, host, secret, ip)
    elif cloud == "gcp":
        _firewall_gcp(secret, ip)
    elif cloud == "aws":
        _firewall_aws(secret, ip)
    else:
        print(f"    [firewall] unknown cloud '{cloud}' — skipping", file=sys.stderr)


# ── Helpers ────────────────────────────────────────────────────────────────────

def _check(binary: str) -> bool:
    return shutil.which(binary) is not None


def _require(binary: str) -> None:
    if not _check(binary):
        typer.echo(
            f"error: '{binary}' not found — brew install it or use the default sqlit mode",
            err=True,
        )
        raise typer.Exit(1)


def _warn_vm_host(host: str) -> None:
    if host.endswith(".internal.cloudapp.net"):
        print(f"warning: '{host}' is a VM-internal hostname — only reachable within the Azure VNet.",
              file=sys.stderr)
        print("         Connect via VPN or use 'az vm run-command'.", file=sys.stderr)


def _effective_host(secret: dict) -> str:
    if secret.get("access_type") == "vm" and secret.get("vm_fqdn_public"):
        return secret["vm_fqdn_public"]
    return secret["host_fqdn"]


def _podman_exec(container: str, cmd: list[str], extra_env: dict[str, str] | None = None) -> None:
    if not _check("podman"):
        typer.echo("error: 'podman' not found — use --cli or default sqlit mode", err=True)
        raise typer.Exit(1)
    tty_flags = ["-it"] if sys.stdin.isatty() else ["-i"]
    env_flags: list[str] = []
    for k, v in (extra_env or {}).items():
        env_flags += ["-e", f"{k}={v}"]
    full = ["podman", "exec", *tty_flags, *env_flags, container, *cmd]
    print(f"==> podman exec {container}  {' '.join(cmd[:3])} ...")
    subprocess.run(full)


def _require_local(host: str) -> None:
    if host not in ("localhost", "127.0.0.1"):
        typer.echo(
            f"error: --container only works with local Podman databases (host=localhost).\n"
            f"       This secret has host={host!r}. Use sqlit (default) or --cli instead.",
            err=True,
        )
        raise typer.Exit(1)


# ── Python REPL ───────────────────────────────────────────────────────────────


def _build_pool_kwargs(
    db_type: str, host: str, port: int, db: str,
    user: str, pw: str, secret: dict,
) -> dict:
    """Build connection parameter dict for the given engine.

    Handles engine-specific differences:
      * DB2   — localhost → 127.0.0.1 (macOS IPv6 bug causes SQL30081N)
      * Oracle — uses 'service' kwarg, not 'database'
      * Informix — needs 'server' (INFORMIXSERVER); reads from secret or defaults
      * PostgreSQL — passes sslmode
    """
    conn_host = "127.0.0.1" if (db_type == "db2" and host == "localhost") else host
    base: dict = {"host": conn_host, "port": port, "user": user, "password": pw}

    if db_type == "oracle":
        base["service"] = db
    elif db_type in ("informix",):
        # "informix" was written as admin_catalog in older secrets; sysmaster is correct.
        base["database"] = "sysmaster" if db == "informix" else db
        base["server"] = blob_extra(secret, "informix_server", "informix")
    elif db_type in ("postgresql", "postgres"):
        base["database"] = db
        base["sslmode"] = str(blob_extra(secret, "sslmode", "require"))
    elif db_type in ("mongodb",):
        # auth_db is the canonical BlobExtras key; auth_source is the pymongo kwarg name.
        base["auth_source"] = str(blob_extra(secret, "auth_db", "admin"))
        base["directConnection"] = True
    else:
        base["database"] = db

    return base


def _make_creator(db_type: str, kw: dict):
    """Return a zero-argument creator callable for *db_type* given connection params."""
    if db_type in ("mysql", "mariadb"):
        def _c_mysql():
            import pymysql  # type: ignore[import-untyped]
            return pymysql.connect(
                host=kw["host"], port=kw.get("port", 3306),
                user=kw["user"], password=kw["password"],
                database=kw.get("database", "mysql"),
                charset=kw.get("charset", "utf8mb4"),
                autocommit=False,
            )
        return _c_mysql
    elif db_type in ("postgresql", "postgres"):
        def _c_postgres():
            import psycopg2  # type: ignore[import-untyped]
            return psycopg2.connect(
                host=kw["host"], port=kw.get("port", 5432),
                user=kw["user"], password=kw["password"],
                dbname=kw.get("database", "postgres"),
                sslmode=kw.get("sslmode", "disable"),
            )
        return _c_postgres
    elif db_type == "sqlserver":
        def _c_sqlserver():
            from mssql_python import connect  # type: ignore[import-untyped]
            h, p = kw["host"], kw.get("port", 1433)
            d, u, pw = kw.get("database", "master"), kw["user"], kw["password"]
            return connect(
                f"Server={h},{p};Database={d};"
                f"Encrypt=yes;TrustServerCertificate=yes;UID={u};PWD={pw}"
            )
        return _c_sqlserver
    elif db_type == "oracle":
        def _c_oracle():
            import oracledb  # type: ignore[import-untyped]
            return oracledb.connect(
                user=kw["user"], password=kw["password"],
                dsn=f"{kw['host']}:{kw.get('port', 1521)}/{kw['service']}",
            )
        return _c_oracle
    elif db_type == "db2":
        def _c_db2():
            import ibm_db_dbi  # type: ignore[import-untyped]
            h, p = kw["host"], kw.get("port", 50000)
            d, u, pw = kw.get("database", "BLUDB"), kw["user"], kw["password"]
            return ibm_db_dbi.connect(
                f"DATABASE={d};HOSTNAME={h};PORT={p};PROTOCOL=TCPIP;UID={u};PWD={pw};Security=",
                "", "",
            )
        return _c_db2
    elif db_type == "informix":
        def _c_informix():
            import informix_db  # type: ignore[import-untyped]
            return informix_db.connect(
                host=kw["host"], port=kw.get("port", 9088),
                user=kw["user"], password=kw["password"],
                database=kw.get("database", "sysmaster"),
                server=kw.get("server", "informix"),
            )
        return _c_informix
    elif db_type in ("mongodb", "mongo"):
        def _c_mongo():
            import pymongo  # type: ignore[import-untyped]
            return pymongo.MongoClient(
                host=kw["host"], port=kw.get("port", 27017),
                username=kw["user"], password=kw["password"],
                authSource=kw.get("auth_source", "admin"),
                directConnection=kw.get("directConnection", True),
            )
        return _c_mongo
    elif db_type == "spark":
        _sh, _sp, _sdb = kw["host"], kw.get("port", 10000), kw.get("database", "default")
        def _c_spark():
            try:
                from pyhive import hive  # type: ignore[import-untyped]
            except ImportError as exc:
                raise SystemExit(
                    "pyhive + thrift required for Spark: pip install 'pyhive>=0.7.0' thrift"
                ) from exc
            return hive.connect(host=_sh, port=int(_sp), auth="NONE", database=_sdb)
        return _c_spark
    else:
        raise ValueError(f"Unknown db_type for REPL: {db_type!r}")


def _repl_help() -> None:
    print("  \\q  quit       — exit")
    print("  \\h  help       — this help")
    print("  SQL ending ;   — execute and display results as a table")
    print("  Ctrl-C         — cancel current input buffer")
    print("  Ctrl-D         — exit")
    print()


def _repl_execute(conn: object, query: str) -> None:
    """Run *query* on *conn* and display results with pandas."""
    import pandas as pd

    try:
        cur = conn.cursor()  # type: ignore[union-attr]
        cur.execute(query)

        if cur.description:
            rows = cur.fetchall()
            columns: list[str] = [str(d[0]) for d in cur.description]
            df = pd.DataFrame(rows, columns=columns)  # type: ignore[arg-type]
            if df.empty:
                print("  (0 rows)")
            else:
                with pd.option_context("display.max_colwidth", None,
                                       "display.width", None,
                                       "display.max_rows", None):
                    print(df.to_string(index=False))
                n = len(df)
                print(f"\n  ({n} row{'s' if n != 1 else ''})")
        else:
            # DML / DDL — commit and report affected rows
            try:
                conn.commit()  # type: ignore[union-attr]
            except Exception:
                pass
            rc = getattr(cur, "rowcount", -1)
            suffix = f"  ({rc} row{'s' if rc != 1 else ''} affected)" if rc >= 0 else ""
            print(f"  OK{suffix}")

    except KeyboardInterrupt:
        print("  (interrupted)")
        try:
            conn.rollback()  # type: ignore[union-attr]
        except Exception:
            pass
    except Exception as exc:
        print(f"  Error: {exc}", file=sys.stderr)
        try:
            conn.rollback()  # type: ignore[union-attr]
        except Exception:
            pass


def _python_repl(db_type: str, pool_kwargs: dict) -> None:
    """Interactive Python REPL: accept SQL, execute via dbkit, display with pandas.

    Multi-line input is accumulated until a line ends with ``;``.
    Ctrl-C clears the current buffer; Ctrl-D / ``\\q`` exits.
    """
    try:
        import pandas as _pd  # noqa: F401  — check early; used in _repl_execute
    except ImportError:
        raise SystemExit(
            "error: 'pandas' not installed.\n"
            "Install it:  pip install pandas\n"
            "Or use sqlit mode:  forgedb sqlcli <key> --sqlit"
        )

    from forgedb.dbkit import create_pool

    # readline gives history + line editing for free when available
    try:
        import readline  # noqa: F401
    except ImportError:
        pass

    host    = str(pool_kwargs.get("host", ""))
    port    = pool_kwargs.get("port", 0)
    db_show = str(pool_kwargs.get("database", pool_kwargs.get("service", "")))
    user    = str(pool_kwargs.get("user", ""))

    print(f"==> {db_type}  {user}@{host}:{port}/{db_show}")
    print("    SQL (end with ;)  |  \\q quit  |  \\h help")
    print()

    pool = create_pool(_make_creator(db_type, pool_kwargs), pool_size=1)
    try:
        with pool.connection() as conn:
            buffer: list[str] = []

            while True:
                prompt = "sql> " if not buffer else "  -> "
                try:
                    line = input(prompt)
                except EOFError:
                    print()
                    break
                except KeyboardInterrupt:
                    if buffer:
                        buffer.clear()
                        print("  (buffer cleared)")
                    else:
                        print()
                        break
                    continue

                stripped = line.strip()

                # Top-level commands (only when no query is in progress)
                if not buffer:
                    if stripped.lower() in ("\\q", "\\quit", "quit", "exit"):
                        break
                    if stripped in ("\\h", "\\help", "help"):
                        _repl_help()
                        continue
                    if not stripped:
                        continue

                buffer.append(line)

                # Wait until the accumulated text ends with ;
                if not "\n".join(buffer).rstrip().endswith(";"):
                    continue

                query = "\n".join(buffer).rstrip().rstrip(";").strip()
                buffer.clear()

                if query:
                    _repl_execute(conn, query)
                print()

    finally:
        pool.dispose()


# ── MongoDB REPL ───────────────────────────────────────────────────────────────

def _mongodb_repl(pool_kwargs: dict) -> None:
    """Interactive MongoDB REPL using pymongo.

    Accepts Python expressions evaluated against ``client`` (MongoClient) and
    ``db`` (the catalog database).  Useful shortcuts:

        ping                       → db.command("ping")
        show collections           → db.list_collection_names()
        db.my_col.find_one()       → first document from my_col
        db.my_col.count_documents({}) → document count
        \\q                         → quit
    """
    from forgedb.dbkit import MongoPool

    try:
        import readline  # noqa: F401
    except ImportError:
        pass

    host     = str(pool_kwargs.get("host", ""))
    port     = pool_kwargs.get("port", 0)
    db_name  = str(pool_kwargs.get("database", pool_kwargs.get("auth_source", "admin")))
    user     = str(pool_kwargs.get("user", ""))

    print(f"==> mongodb  {user}@{host}:{port}/{db_name}")
    print("    Python expressions  |  client / db available  |  \\q quit  |  \\h help")
    print()

    pool = MongoPool(_make_creator("mongodb", pool_kwargs), pool_size=1)
    try:
        with pool.connection() as client:
            db = client[db_name]  # type: ignore[index]
            client.admin.command("ping")   # type: ignore[union-attr]  — verify connectivity

            _SHORTCUTS: dict[str, str] = {
                "ping":               'client.admin.command("ping")',
                "show dbs":           "client.list_database_names()",
                "show databases":     "client.list_database_names()",
                "show collections":   "db.list_collection_names()",
            }

            while True:
                try:
                    line = input("mongo> ").strip()
                except EOFError:
                    print()
                    break
                except KeyboardInterrupt:
                    print()
                    break

                if not line:
                    continue
                if line.lower() in ("\\q", "\\quit", "quit", "exit"):
                    break
                if line in ("\\h", "\\help", "help"):
                    print("  Python expressions against client (MongoClient) and db (Database)")
                    print("  Shortcuts: ping | show dbs | show collections")
                    print("  \\q  quit")
                    print()
                    continue

                expr = _SHORTCUTS.get(line.lower(), line)
                try:
                    result = eval(expr, {"__builtins__": {}},  # type: ignore[arg-type]
                                  {"client": client, "db": db})
                    print(f"  {result}")
                except Exception as exc:
                    print(f"  Error: {exc}", file=sys.stderr)
                print()
    finally:
        pool.dispose()


# ── sqlit ──────────────────────────────────────────────────────────────────────

def _sqlit_binary() -> str:
    """Return the sqlit binary path, preferring the active venv over system PATH.

    Running sqlit from the same venv as forgedb ensures all DB drivers
    (ibm-db, oracledb, pymysql, etc.) are importable by sqlit-tui.
    A Homebrew or pipx sqlit has its own isolated environment and will
    report "Driver import failed" for any driver not installed there.
    """
    venv_sqlit = Path(sys.executable).parent / "sqlit"
    if venv_sqlit.exists():
        return str(venv_sqlit)
    system = shutil.which("sqlit")
    if system:
        return system
    raise SystemExit(
        "error: 'sqlit' not found.\n"
        "Install it into the forgedb venv:  pip install sqlit-tui\n"
        "Or:  pip install 'forgedb[dev]'"
    )


def _sqlit_connect(db_type: str, host: str, port: int, db: str, user: str, pw: str) -> None:
    _warn_vm_host(host)
    scheme = {"mysql": "mysql", "postgresql": "postgresql", "sqlserver": "mssql",
              "oracle": "oracle", "db2": "db2",
              "mariadb": "mysql", "mongodb": "mongodb"}.get(db_type, db_type)
    connect_host = host
    extra_params = ""
    if db_type == "db2":
        # ibm_db_sa resolves 'localhost' to ::1 (IPv6) on macOS, which causes
        # SQL30081N / ECONNRESET.  Force IPv4 and disable SSL negotiation.
        if connect_host == "localhost":
            connect_host = "127.0.0.1"
        extra_params = "?Security="
    url = f"{scheme}://{quote_plus(user)}:{quote_plus(pw)}@{connect_host}:{port}/{db}{extra_params}"
    print(f"==> sqlit {scheme}://{user}:***@{connect_host}:{port}/{db}{extra_params}")
    subprocess.run([_sqlit_binary(), url])


# ── MySQL / MariaDB ────────────────────────────────────────────────────────────

def _mysql_connect(host: str, port: int, db: str, user: str, pw: str,
                   mode: ConnectMode, container: str) -> None:
    if mode == "sqlit":
        _sqlit_connect("mysql", host, port, db, user, pw)
    elif mode == "container":
        _require_local(host)
        _podman_exec(
            container,
            ["mysql", f"--user={user}", "--host=127.0.0.1", "--port=3306",
             f"--database={db}", "--protocol=TCP"]
            + (["--batch", "--skip-column-names", "--silent"] if not sys.stdin.isatty() else []),
            extra_env={"MYSQL_PWD": pw},
        )
    else:
        _require("mysql")
        _warn_vm_host(host)
        cmd = ["mysql", "--user", user, "--host", host, "--port", str(port),
               "--database", db, "--protocol=TCP"]
        print(f"==> mysql --user {user} --host {host} --port {port} --database {db}")
        if not sys.stdin.isatty():
            cmd += ["--batch", "--skip-column-names", "--silent"]
        subprocess.run(cmd, env={**os.environ, "MYSQL_PWD": pw})


# ── PostgreSQL ─────────────────────────────────────────────────────────────────

def _psql_connect(host: str, port: int, db: str, user: str, pw: str,
                  sslmode: str, mode: ConnectMode, container: str) -> None:
    if mode == "sqlit":
        _sqlit_connect("postgresql", host, port, db, user, pw)
    elif mode == "container":
        _require_local(host)
        cmd = ["psql", "-U", user, "-d", db] + ([] if sys.stdin.isatty() else ["-q", "--csv", "--tuples-only"])
        _podman_exec(container, cmd, extra_env={"PGPASSWORD": pw})
    else:
        _require("psql")
        _warn_vm_host(host)
        tcp_host = "127.0.0.1" if host == "localhost" else host
        url = f"postgresql://{user}@{tcp_host}:{port}/{db}?sslmode={sslmode}&gssencmode=disable"
        print(f"==> PGPASSWORD=*** psql {url}")
        cmd = ["psql", url] + ([] if sys.stdin.isatty() else ["-q", "--csv", "--tuples-only"])
        subprocess.run(cmd, env={**os.environ, "PGPASSWORD": pw, "PGCONNECT_TIMEOUT": "10"})


# ── SQL Server ─────────────────────────────────────────────────────────────────

def _sqlcmd_connect(host: str, port: int, db: str, user: str, pw: str,
                    mode: ConnectMode, container: str) -> None:
    if mode == "sqlit":
        _sqlit_connect("sqlserver", host, port, db, user, pw)
    elif mode == "container":
        _require_local(host)
        sqlcmd = "/opt/mssql-tools18/bin/sqlcmd"
        for candidate in ("/opt/mssql-tools18/bin/sqlcmd", "/opt/mssql-tools/bin/sqlcmd"):
            probe = subprocess.run(["podman", "exec", container, "test", "-f", candidate],
                                   capture_output=True)
            if probe.returncode == 0:
                sqlcmd = candidate
                break
        cmd = [sqlcmd, "-S", f"localhost,{port}", "-d", db, "-U", user, "-P", pw, "-C"]
        if not sys.stdin.isatty():
            cmd += ["-h", "-1"]
        _podman_exec(container, cmd)
    else:
        _require("sqlcmd")
        _warn_vm_host(host)
        print(f"==> sqlcmd -S {host},{port} -d {db} -U {user} -P *** -C")
        cmd = ["sqlcmd", "-S", f"{host},{port}", "-d", db, "-U", user, "-P", pw, "-C"]
        if not sys.stdin.isatty():
            cmd += ["-h", "-1"]
        subprocess.run(cmd)


# ── Oracle ─────────────────────────────────────────────────────────────────────

def _sqlplus_connect(host: str, port: int, service: str, user: str, pw: str,
                     mode: ConnectMode, container: str) -> None:
    if mode == "sqlit":
        _sqlit_connect("oracle", host, port, service, user, pw)
    elif mode == "container":
        _require_local(host)
        _podman_exec(container, ["sqlplus", "-L", f"{user}/{pw}@//localhost:{port}/{service}"])
    else:
        _require("sqlplus")
        _warn_vm_host(host)
        print(f"==> sqlplus -L {user}/***@//{host}:{port}/{service}")
        subprocess.run(["sqlplus", "-L", f"{user}/{pw}@//{host}:{port}/{service}"])


# ── DB2 ────────────────────────────────────────────────────────────────────────

def _db2_connect(host: str, port: int, db: str, user: str, pw: str,
                 mode: ConnectMode, container: str) -> None:
    if mode == "sqlit":
        _sqlit_connect("db2", host, port, db, user, pw)
    elif mode == "container":
        _require_local(host)
        script = f"db2 connect to {db} user {user} using '{pw}' && db2"
        _podman_exec(container, ["su", "-", "db2inst1", "-c", script])
    else:
        _require("db2")
        _warn_vm_host(host)
        node  = "FORGEDB_TMP"
        alias = f"FDB_{db[:8].upper()}"
        subprocess.run(["db2", f"catalog tcpip node {node} remote {host} server {port}"],
                       capture_output=True)
        subprocess.run(["db2", f"catalog database {db} as {alias} at node {node}"],
                       capture_output=True)
        print(f"==> db2 (catalogued {alias} → {host}:{port}/{db})")
        print(f"    In the db2 prompt:  connect to {alias} user {user} using $password")
        subprocess.run(["db2"])


# ── Container lifecycle (start-if-stopped / restore) ──────────────────────────

def _is_podman_blob(secret: dict) -> bool:
    return bool(secret.get("podman_container"))


def _wait_tcp(secret: dict, retries: int = 30, interval: float = 2.0) -> None:
    """Poll until the container's DB port is reachable, up to retries × interval seconds."""
    import time
    from forgedb.core.net_probe import tcp_reachable

    host = _effective_host(secret)
    port = int(secret.get("port", 0))
    for _ in range(retries):
        if tcp_reachable(host, port):
            return
        time.sleep(interval)
    raise SystemExit(
        f"error: container DB at {host}:{port} did not become reachable after"
        f" {retries * interval:.0f}s"
    )


def _dispatch_with_lifecycle(
    secret: dict,
    username: str | None,
    dba: bool,
    mode: ConnectMode,
    container_name: str,
    catalog: str = "",
) -> None:
    """Activate Podman connection, start container if stopped, dispatch, then restore state."""
    from forgedb.container.identity import activate_from_blob
    from forgedb.container.client import container_state
    from forgedb.container.exec import podman_start, podman_stop

    activate_from_blob(secret)
    ctr = secret.get("podman_container") or container_name
    was_running = container_state(ctr) == "running"
    if not was_running:
        print(f"    [sqlcli] starting container {ctr!r} ...", file=sys.stderr)
        podman_start(ctr)
        _wait_tcp(secret)
    try:
        _dispatch(secret, username, dba, mode, container_name=container_name, catalog=catalog)
    finally:
        if not was_running:
            print(f"    [sqlcli] stopping container {ctr!r} (restoring stopped state) ...",
                  file=sys.stderr)
            podman_stop(ctr)


# ── Dispatch ───────────────────────────────────────────────────────────────────

def _dispatch(secret: dict, username: str | None, dba: bool,
              mode: ConnectMode, container_name: str, catalog: str = "") -> None:
    db_type = secret.get("db_type", "").casefold()
    host    = _effective_host(secret)
    port    = int(secret.get("port", _DEFAULT_PORT.get(db_type, 0)))
    ctr     = secret.get("podman_container") or secret.get("server_name") or container_name

    _ensure_firewall(db_type, host, secret)

    if mode == "python":
        if dba:
            dba_obj = secret.get("dba") or {}
            user = str(dba_obj.get("user") or secret.get("dba__user") or secret["user"])
            pw   = str(dba_obj.get("password") or secret.get("dba__password") or secret.get("password", ""))
            db   = str(dba_obj.get("catalog") or secret.get("dba__catalog")
                       or _DEFAULT_CATALOG.get(db_type, secret["catalog"]))
        elif username:
            user, pw, db = _resolve_named_user(secret, username)
        else:
            user, pw, db = secret["user"], secret.get("password", ""), secret["catalog"]

        if catalog:
            db = catalog
        # Oracle: use PDB service name, not the catalog field
        effective_db = str(secret.get("pdb", db)) if db_type == "oracle" else db

        if db_type in ("mongodb",):
            _mongodb_repl(_build_pool_kwargs(db_type, host, port,
                                             effective_db, user, pw, secret))
        else:
            _python_repl(db_type, _build_pool_kwargs(db_type, host, port,
                                                     effective_db, user, pw, secret))
        return

    if dba:
        dba_obj = secret.get("dba") or {}
        user = str(dba_obj.get("user") or secret.get("dba__user") or secret["user"])
        pw   = str(dba_obj.get("password") or secret.get("dba__password") or secret.get("password", ""))
        db   = str(dba_obj.get("catalog") or secret.get("dba__catalog")
                   or _DEFAULT_CATALOG.get(db_type, secret["catalog"]))
    elif username:
        user, pw, db = _resolve_named_user(secret, username)
        print(f"    [sqlcli] connecting as {user} (from users dict)", file=sys.stderr)
    else:
        user, pw, db = secret["user"], secret.get("password", ""), secret["catalog"]

    if catalog:
        db = catalog

    if db_type in ("mysql", "mariadb"):
        _mysql_connect(host, port, db, user, pw, mode, ctr)
    elif db_type in ("postgresql", "postgres"):
        _psql_connect(host, port, db, user, pw, secret.get("sslmode", "require"), mode, ctr)
    elif db_type == "sqlserver":
        _sqlcmd_connect(host, port, db, user, pw, mode, ctr)
    elif db_type == "oracle":
        _sqlplus_connect(host, port, secret.get("pdb", db), user, pw, mode, ctr)
    elif db_type == "db2":
        _db2_connect(host, port, db, user, pw, mode, ctr)
    elif db_type in ("mongodb", "informix"):
        _sqlit_connect(db_type, host, port, db, user, pw)
    elif db_type == "spark":
        _python_repl("spark", _build_pool_kwargs("spark", host, port, db, user, pw, secret))
    else:
        typer.echo(
            f"error: unknown db_type '{db_type}' in secret — "
            "expected mysql, mariadb, postgresql, sqlserver, oracle, db2, mongodb, informix, spark",
            err=True,
        )
        raise typer.Exit(1)


# ── Public entry point (called from cli.py) ───────────────────────────────────

def _ping_vm(blob: dict[str, object], expected: str) -> None:
    """SSH to a VM blob and print *expected* on success."""
    import shlex

    from forgedb.cloudkit.sshkit import run as ssh_run

    host = str(blob.get("host") or "")
    if not host:
        raise SystemExit("VM blob missing required field 'host'")
    user = str(blob.get("user") or "azureuser")
    key_path = str(blob.get("key_path") or "")
    remote = f"printf '%s\\n' {shlex.quote(expected)}"
    out = ssh_run(host, user, remote, key_path=key_path)
    if out.strip() != expected:
        raise SystemExit(
            f"VM ping failed: expected output {expected!r}, got {out.strip()!r}"
        )
    print(expected)


def _ping_db(
    secret: dict,
    expected: str,
    *,
    username: str | None,
    dba: bool,
    catalog: str = "",
) -> None:
    """Run engine ping query; print *expected* on success."""
    db_type = secret.get("db_type", "").casefold()
    host = _effective_host(secret)
    port = int(secret.get("port", _DEFAULT_PORT.get(db_type, 0)))

    if dba:
        dba_obj = secret.get("dba") or {}
        user = str(dba_obj.get("user") or secret.get("dba__user") or secret["user"])
        pw = str(dba_obj.get("password") or secret.get("dba__password") or secret.get("password", ""))
        db = str(dba_obj.get("catalog") or secret.get("dba__catalog")
                  or _DEFAULT_CATALOG.get(db_type, secret.get("catalog", "")))
    elif username:
        user, pw, db = _resolve_named_user(secret, username)
    else:
        user = str(secret["user"])
        pw = str(secret.get("password", ""))
        db = str(secret["catalog"])

    if catalog:
        db = catalog
    effective_db = str(secret.get("pdb", db)) if db_type == "oracle" else db

    if db_type in ("mongodb", "mongo"):
        import pymongo  # type: ignore[import-untyped]
        client = pymongo.MongoClient(
            host=host, port=port,
            username=user, password=pw,
            authSource=str(blob_extra(secret, "auth_db", "admin")),
            directConnection=True,
            serverSelectionTimeoutMS=5000,
        )
        try:
            result = client.admin.command("ping")
            if result.get("ok") != 1.0:
                raise SystemExit(f"MongoDB ping returned {result!r}")
        finally:
            client.close()
        print(expected)
        return

    ping_sql = _PING_SQL.get(db_type)
    if ping_sql is None:
        raise SystemExit(f"No ping query defined for db_type={db_type!r}")

    kw = _build_pool_kwargs(db_type, host, port, effective_db, user, pw, secret)
    creator = _make_creator(db_type, kw)
    conn = creator()
    try:
        cur = conn.cursor()  # type: ignore[union-attr]
        cur.execute(ping_sql)
        row = cur.fetchone()
        if not row:
            raise SystemExit(f"Ping query returned no rows for db_type={db_type!r}")
        if str(row[0]) != expected:
            raise SystemExit(
                f"Ping failed: expected {expected!r}, query returned {row[0]!r}"
            )
    finally:
        try:
            conn.close()  # type: ignore[union-attr]
        except Exception:
            pass
    print(expected)


def ping(
    key: str,
    expected: str = "1",
    *,
    username: str | None = None,
    dba: bool = False,
    scope: str = "",
    ck_profile: str = "default",
    catalog: str = "",
) -> None:
    """Connectivity smoke test: run engine ping or VM ssh printf; print *expected*."""
    _ = ck_profile  # reserved for future scope/profile overrides
    resolved_scope = scope or _default_scope()
    if not resolved_scope:
        raise SystemExit(
            "error: --scope required (or set app.secret_scope in cloudkit profile)"
        )

    resolved = lsec.resolve(resolved_scope, key)
    if resolved is None:
        raise SystemExit(
            f"'{key}' not found in scope '{resolved_scope}'.\n"
            "Provision with:  forgedb <engine> podman setup   or   forgedb vm azure setup"
        )
    _name, secret = resolved
    if secret.get("_bootstrap"):
        raise SystemExit(
            f"Secret '{_name}' is bootstrap-only (not configured). Run configure/setup first."
        )
    # VM blobs (db_type='vmp') use SSH ping; all others are database connections.
    if secret.get("db_type") == "vmp":
        _ping_vm(secret, expected)
    else:
        _ping_db(secret, expected, username=username, dba=dba, catalog=catalog)


def run(key: str, username: str | None = None, dba: bool = False,
        cli: bool = False, container: bool = False, sqlit: bool = False,
        scope: str = "", ck_profile: str = "default", ping_value: str | None = None,
        catalog: str = "") -> None:
    """Open an interactive DB session, or run a one-shot ping when *ping_value* is set."""
    if ping_value is not None:
        ping(key, ping_value, username=username, dba=dba, scope=scope, ck_profile=ck_profile,
             catalog=catalog)
        return
    n_modes = sum([cli, container, sqlit])
    if n_modes > 1:
        raise SystemExit("error: --cli, --container, and --sqlit are mutually exclusive")
    resolved_scope = scope or _default_scope()
    if not resolved_scope:
        raise SystemExit(
            "error: --scope required (or set app.secret_scope in cloudkit profile)"
        )
    mode: ConnectMode = (
        "cli"       if cli       else
        "container" if container else
        "sqlit"     if sqlit     else
        "python"
    )
    secret = _load_secret(key, resolved_scope)
    if _is_podman_blob(secret):
        _dispatch_with_lifecycle(secret, username, dba, mode, container_name=key, catalog=catalog)
    else:
        _dispatch(secret, username, dba, mode, container_name=key, catalog=catalog)


# ── Standalone CLI (./sqlcli.py <key> [options]) ──────────────────────────────

_app = typer.Typer(add_completion=False)


@_app.command()
def _main(
    key: str = typer.Argument(..., help="Secret name (container or cloud resource key)"),
    username: str | None = typer.Argument(None, help="Named user from secret (default: lfc_user)"),
    dba: bool = typer.Option(False, "--dba", help="Use DBA credentials"),
    ping: str | None = typer.Option(None, "--ping", help="Run connectivity check; print this value on success"),
    sqlit: bool = typer.Option(False, "--sqlit", help="Use sqlit-tui instead of Python REPL"),
    cli: bool = typer.Option(False, "--cli", help="Use native host client"),
    container: bool = typer.Option(False, "--container", help="podman exec into running container"),
    scope: str = typer.Option("", "--scope", help="Secret scope (default: from cloudkit profile)"),
    ck_profile: str = typer.Option("default", "--ck-profile", "-p", help="CloudKit profile"),
) -> None:
    """Open an interactive DB session from a local forgedb secret.

    Default mode: Python REPL — pure-Python DBAPI connection with pandas table display.
    Use --ping 1 for a one-shot connectivity check (prints 1 on success).
    Use --sqlit for the sqlit-tui TUI, --cli for the native host client.
    """
    run(key, username=username, dba=dba, cli=cli, container=container, sqlit=sqlit,
        scope=scope, ck_profile=ck_profile, ping_value=ping)


if __name__ == "__main__":
    _app()

# forgedb

[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/forgedb)](https://pypi.org/project/forgedb/)
[![License](https://img.shields.io/badge/license-Internal-blue)](LICENSE)
[![testcontainers](https://img.shields.io/badge/testcontainers-compatible-brightgreen)](https://testcontainers-python.readthedocs.io/)

Multi-cloud, multi-engine database provisioning for LakeFlow Connect.

## Install

### From TestPyPI (pre-release)

Use `uv` to avoid TestPyPI's inflated fake packages (e.g. `pymongo-10.10.10.10`,
`FASTAPI-1.0`) shadowing the real ones. `--index-strategy unsafe-first-match`
checks PyPI first; TestPyPI is only consulted for packages absent from PyPI
(i.e. `forgedb` itself):

```bash
uv pip install forgedb==0.2.0 \
  --extra-index-url https://test.pypi.org/simple/ \
  --index-strategy unsafe-first-match
```

If you must use plain `pip`, install `forgedb` without its dependencies first,
then let pip resolve all dependencies from PyPI alone:

```bash
pip install --no-deps \
  --extra-index-url https://test.pypi.org/simple/ \
  forgedb==0.2.0
pip install fastapi uvicorn[standard] mcp pydantic pydantic-settings \
  typer httpx pyyaml pandas "testcontainers[core]" "docker>=7.0.0" ansible-core \
  boto3 azure-identity databricks-sdk google-auth \
  psycopg2-binary oracledb pymysql pymongo ibm-db informix-driver mssql-python
```

### From PyPI (once promoted)

```bash
pip install forgedb
```

### Development (editable install from source)

```bash
git clone https://github.com/rsleedbx/forgedb2.git
cd forgedb2
python -m venv .venv && source .venv/bin/activate
pip install -e .
```

## First-time setup (local)

Use this path on a new machine, after deleting Lima, or when reprovisioning from
scratch. On macOS, `forgedb setup local` installs prerequisites from
[`Brewfile`](Brewfile) and creates the Lima Rosetta2 Podman VM
(`forgedb-lima-rosetta2-podman`) sized to half the host CPU and RAM. On Linux it
checks tools and uses native Podman.

```bash
git clone https://github.com/rsleedbx/forgedb2.git
cd forgedb2
python -m venv .venv && source .venv/bin/activate
pip install -e .

forgedb setup local          # tools + Lima VM (macOS) or tool check (Linux)
forgedb setup check          # read-only status

forgedb sqlserver podman setup --version 2019   # one engine
# or provision every engine:
./scripts_bash/create-all.sh
```

Verify the Podman connection (macOS):

```bash
podman --connection forgedb-lima-rosetta2-podman info
```

If `limactl` or `podman` is missing:

```bash
brew bundle --file Brewfile
forgedb setup local-lima     # recreate Lima VM only (skip tool install)
```

### Lima VM sizing (macOS)

`forgedb setup local-lima` sizes `forgedb-lima-rosetta2-podman` to **half the host
CPU count** and **half the host RAM** (minimum 4 GiB). Values are read from `sysctl`
on each run.

```bash
forgedb setup check          # show host + runtime status
limactl list                 # confirm CPUS and MEMORY columns
```

Re-apply the default sizing after a host RAM or CPU change:

```bash
forgedb setup local-lima     # stop VM, restart with half host CPU/RAM
```

Custom sizing (manual override):

```bash
limactl stop forgedb-lima-rosetta2-podman
limactl start --yes --cpus 8 --memory 24 forgedb-lima-rosetta2-podman
```

Delete the Lima VM and recreate from scratch (empty VM, no containers):

```bash
forgedb setup local-lima-reset
```

To wipe all local database containers and volumes (keeps the Lima VM):

```bash
./scripts_bash/create-all.sh --prune
```

Per-engine teardown:

```bash
forgedb sqlserver podman teardown --server <instance_id>
```

Further reading: [local-lima.md](docs/local-lima.md) (runtimes, image cache, RAM),
[podman-provision-issues.md](docs/podman-provision-issues.md) (troubleshooting).

## Getting Started

### 1. Local — testcontainers

Works with [testcontainers-python](https://github.com/testcontainers/testcontainers-python)
exactly as documented — no wrapper required:

```python
>>> import forgedb  # disables Ryuk, configures env
>>> from testcontainers.postgres import PostgresContainer

>>> with PostgresContainer("postgres:16") as pg:
...
...     import forgedb.dbkit as sa  # or: import sqlalchemy as sa (dbkit = lightweight connection+pool only)
...
...     engine = sa.create_engine(pg.get_connection_url())
...     with engine.begin() as conn:
...         version, = conn.execute(sa.text("select version()")).fetchone()
>>> version
'PostgreSQL 16...'
```

`forgedb.dbkit` is a drop-in for `sqlalchemy` at the Core query level — same
`create_engine`, `text`, `engine.begin()`, `conn.execute()`, `Result`, `Row` API,
with no ORM, no query builder, and no migrations. The key difference: it talks
directly to the DBAPI driver with no dialect layer, so you can upgrade to the latest
`oracledb`, `mssql-python`, or `informix-driver` without waiting for SQLAlchemy to
add or update its dialect. The driver is always in full control.

### 2. Cloud — same code, real database

Replace `.local()` with any cloud target. The API is identical:

```python
>>> with Postgres.aws_rds(version="16") as pg:     # AWS RDS
...     engine = sa.create_engine(pg.get_connection_url())
...     with engine.begin() as conn:
...         version, = conn.execute(sa.text("select version()")).fetchone()
>>> version
'PostgreSQL 16...'
```

Every cloud and variant follows the same pattern:

```python
from forgedb.providers.context import Postgres, MySQL, SqlServer

with Postgres.aws_rds() as pg:          # AWS RDS
    ...
with Postgres.aws_aurora() as pg:       # AWS Aurora (cluster endpoint)
    ...
with Postgres.gcp_cloud_sql() as pg:    # GCP Cloud SQL
    ...
with Postgres.gcp_alloy() as pg:        # GCP AlloyDB
    ...
with Postgres.azure_flexible() as pg:   # Azure Flexible Server
    ...

with SqlServer.azure_sql() as sql:      # Azure SQL (serverless / DTU / vCore)
    ...
with SqlServer.azure_mi() as sql:       # Azure SQL Managed Instance
    ...
with SqlServer.azure_vm() as sql:       # SQL Server on Azure VM
    ...
with SqlServer.aws_rds() as sql:        # AWS RDS SE (required for CDC)
    ...
```

### 3. Full power — switch backends with one env var

Write the code once. Point `$DB_BACKEND` at any target:

```python
with Postgres.make() as pg:             # reads $DB_BACKEND, default "local"
    engine = DBAPIPool.from_url(pg.get_connection_url())
    with engine.begin() as conn:
        version, = conn.execute(text("select version()")).fetchone()
```

```bash
DB_BACKEND=local           pytest tests/   # fast local iteration
DB_BACKEND=aws-rds         pytest tests/   # AWS RDS
DB_BACKEND=aws-aurora      pytest tests/   # AWS Aurora cluster
DB_BACKEND=gcp-cloud-sql   pytest tests/   # GCP Cloud SQL
DB_BACKEND=azure-flexible  pytest tests/   # Azure PostgreSQL / MySQL Flexible Server
DB_BACKEND=azure-sql       pytest tests/   # Azure SQL (SQL Server serverless / vCore)
DB_BACKEND=azure-mi        pytest tests/   # Azure SQL Managed Instance
```

All backends expose the same [`DbContainer`](https://testcontainers-python.readthedocs.io/)
API: `get_connection_url()`, `get_container_host_ip()`, `get_exposed_port()`.

## Supported engines and clouds

| Engine          | AWS RDS | AWS Aurora | GCP Cloud SQL | GCP AlloyDB | Azure Flexible | Azure SQL | Azure MI | Azure VM | Local |
|-----------------|:-------:|:----------:|:-------------:|:-----------:|:--------------:|:---------:|:--------:|:--------:|:-----:|
| MySQL           |   ✓     |    ✓       |      ✓        |      —      |       ✓        |     —     |    —     |    ✓     |   ✓   |
| PostgreSQL      |   ✓     |    ✓       |      ✓        |      ✓      |       ✓        |     —     |    —     |    ✓     |   ✓   |
| SQL Server      |   ✓     |    —       |      ✓        |      —      |       —        |     ✓     |    ✓     |    ✓     |   ✓   |
| Oracle          |   ✓     |    —       |      —        |      —      |       —        |     —     |    —     |    —     |   ✓   |
| MariaDB         |   —     |    —       |      —        |      —      |       —        |     —     |    —     |    —     |   ✓   |
| MongoDB         |   —     |    —       |      —        |      —      |       —        |     —     |    —     |    —     |   ✓   |
| DB2             |   —     |    —       |      —        |      —      |       —        |     —     |    —     |    —     |   ✓   |
| Informix        |   —     |    —       |      —        |      —      |       —        |     —     |    —     |    —     |   ✓   |
| Spark (Delta)   |   —     |    —       |      —        |      —      |       —        |     —     |    —     |    —     |   ✓   |
| Spark + UC      |   —     |    —       |      —        |      —      |       —        |     —     |    —     |    —     |   ✓   |

### 4. Spark + Delta Lake / Unity Catalog

OSS Apache Spark with Delta Lake, and optionally Unity Catalog, run as local Podman containers:

```python
from forgedb.providers.context import Spark, SparkUnity
import forgedb.dbkit as sa

# Spark + Delta Lake (single container)
with Spark.local() as sp:
    engine = sa.create_engine(sp.get_connection_url())
    with engine.begin() as conn:
        conn.execute(sa.text("CREATE TABLE demo USING DELTA AS SELECT 1 AS id"))

# Spark + Unity Catalog (two containers: Spark Thrift Server + UC sidecar)
with SparkUnity.local() as sp:
    engine = sa.create_engine(sp.get_connection_url())
    with engine.begin() as conn:
        conn.execute(sa.text("USE unity.default"))
        rows = conn.execute(sa.text("SHOW TABLES")).fetchall()
```

CLI equivalents:

```bash
forgedb spark     podman setup     # Spark + Delta Lake  → hive://localhost:<port>/default
forgedb spark_uc  podman setup     # Spark + Unity Catalog → hive://localhost:10050/default
forgedb sqlcli robert-lee-spark-latest--native-<epoch>     # interactive SQL REPL
forgedb sqlcli robert-lee-spark-uc-latest--native-<epoch>  # USE unity.default; SHOW TABLES;
```

Both require the `spark` extra: `pip install -e '.[spark]'`
(`pyhive>=0.7.0`, `thrift>=0.16.0`, `thrift_sasl>=0.4.3`).

Spark JVMs run at `--driver-memory 512m`; running both simultaneously requires the Podman VM
to have at least 12 GB memory (`podman machine set --memory 12288`).

## Quick start — CLI

```bash
pip install -e .

forgedb mysql podman setup
forgedb mysql aws setup --size lowest --version lts
forgedb postgres azure-flexible setup --env dev
forgedb sqlserver azure-mi teardown
```

## Further reading

- [Architecture SSOT](docs/architecture-ssot.md) — layer stack, identity keys, where to edit (read before changing providers or engines)
- [DBAPIPool](docs/dbapi-pool.md) — connection pool API, `from_url`, driver mapping
- [Podman hosts — overview](docs/podman-hosts.md) — which host to use: local Mac, bring-your-own, or cloud VM
- [Local containers — Podman, Lima, ForgeDbContainer](docs/local-lima.md) — runtime selection, image cache, volume snapshots, SELinux notes
- [Remote Podman host (bring-your-own)](docs/remote-podman-host.md) — `setup-remote`, SSH key + passwordless sudo prerequisites, troubleshooting
- [Cloud VM Podman host (forgedb-provisioned)](docs/cloud-vm-podman-host.md) — `forgedb vm azure setup` / `forgedb vm gcp setup`, teardown

## MCP server

```bash
forgedb-server                        # stdio (Cursor / Claude Desktop)
forgedb mcp setup                     # SSE LaunchAgent on http://127.0.0.1:8765/sse
```

See [MCP server — setup, restart, troubleshooting](docs/mcp-server.md) for transports, the `forgedb mcp` commands, and how to recover from SSE 500 errors.

Deploy as a Databricks App: `databricks apps deploy forgedb --source-code-path .`

## Configuration

### Cloudkit profile

Create `~/.cloudkit/<name>.json`:

```json
{
  "azure":      {"subscription_id": "...", "resource_group": "...", "location": "eastus"},
  "aws":        {"profile": "default", "region": "us-east-1"},
  "gcp":        {"project": "my-proj", "region": "us-central1"},
  "databricks": {"profile": "DEFAULT", "secret_scope": "forgedb"},
  "app":        {"user_prefix": "", "scenario": "lfc"}
}
```

Then: `CLOUDKIT_PROFILE=name forgedb ...` or `--profile name`.

### Environment variables

| Variable                          | Default  | Description                                              |
|-----------------------------------|----------|----------------------------------------------------------|
| `TESTCONTAINERS_RYUK_DISABLED`    | `true`   | Ryuk disabled by default; forgedb manages its own lifecycle |
| `TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE` | —  | Override Docker socket path for Ryuk (if re-enabled)    |
| `CLOUDKIT_PROFILE`                | —        | Active cloudkit profile name                             |
| `FORGEDB_HISTORY_DB`              | `~/.forgedb/history.db` | SQLite event log path                     |

## Module layout

```
forgedb.container       Docker/Podman/Lima runtime, image cache, volume snapshots
  ForgeDbContainer      DockerContainer subclass — Podman routing, live logs, snapshots
  runtime.py            Target/connection selection (native/qemu)
  images.py             Image cache: offline save/load, arch-aware pull
  snapshots.py          Volume export/import, snapshot naming, sidecar metadata
  diskspace.py          VM disk space guard + automatic image eviction
  logs.py               Live log streaming, readiness wait, gzip archival

forgedb.dbkit           Connection pool kit — no SQLAlchemy dependency
  DBAPIPool             DBAPI 2.0 pool with SQLAlchemy Core-style API
  Pool                  Generic pool (MongoDB, HTTP sessions, anything with .close())
  MongoPool             pymongo MongoClient pool with ping/count/find_one

forgedb.engines.<engine>
  EngineProfile         Engine metadata (ports, admin user, version matrix)
  configure.py          Engine-specific DDL: users, grants, CDC/binlog/WAL setup

forgedb.providers.<cloud>
  provision / configure / teardown / stop / start

forgedb.core            State, versions, sizing, history (SQLite event log), secrets
forgedb.cloudkit        HTTP client factories, identity, cloud REST primitives
forgedb.mcp             FastMCP server — tools, resources, prompts
forgedb.cli             Typer CLI: forgedb <engine> <cloud> <command>
```

## Contributing

Engine lifecycle knowledge flows one way: forgedb discovers a behaviour → fix lands
in `engines/*/podman_op.py` first → the fix is ported to
[testcontainers-python](https://github.com/testcontainers/testcontainers-python) as
a standalone PR. See [`docs/testcontainers-contribution-plan.md`](docs/testcontainers-contribution-plan.md)
for the full PR queue.

Each testcontainers PR is self-contained — no forgedb imports, no base-class changes,
reviewable independently.

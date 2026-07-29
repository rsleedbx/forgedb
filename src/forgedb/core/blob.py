"""
v2 LFC conn blob builder + Unity Catalog connection helper.

Shape (the canonical conn blob is read by forgedb.core.conn -> SQLAlchemy URL):
{
  "version":          "v2",
  "host_fqdn":        "...",
  "port":             3306,
  "db_type":          "mysql" | "postgresql" | "sqlserver" | "oracle" | "mongodb" | ...,
  "catalog":          "lfc_test_db_...",
  "schema":           "lfc_test_db_...",
  "replication_mode": "binlog" | "logical" | "cdc" | "ct" | "logminer" | "oplog" | "both",
  "access_type":      "public" | "png" | "private-endpoint" | "local" | "vm",
  "cloud": {
    "provider":        "azure" | "aws" | "gcp" | "local",
    "location":        "<region>",
    # Azure only:
    "subscription_id": "...",
    "resource_group":  "...",
    "tenant_id":       "...",
    # AWS only:
    "region":          "...",
    "profile":         "...",
    "vpc_id":          "...",
    # GCP only:
    "project":         "...",
    "region":          "...",
  },
  "user":             "lfc_user",
  "password":         "...",
  "dba":              {"user": "...", "password": "...", "catalog": "..."},
  "server_name":      "...",        # same as instance_id (UC/LFC consumers)
  "instance_id":      "...",        # lsec key; {arm}-{service}-{location}-{epoch}
  "podman_container": "...",        # Podman --name (container paths only)
  "location":         "local",      # slug of host: "local" or VM name slug
  "reachability":     {...},        # dial + transport (container paths only)
  "parent_vm":        "...",        # vm_secrets name (remote Podman setup only)
  "routing":          {"public": {"user": "lfc_user_public", "password": "..."},
                       "png":    {"user": "lfc_user_png",    "password": "..."}},
  "users":            {"lfc_user": {"password": "...", "catalog": "...",
                                    "schema": "...", "replication_mode": "..."},
                       "lfc_user_public": {...}, "lfc_user_png": {...}},
  # Engine-specific extras (typed via BlobExtras below):
  "trust":            True,          # SQL Server: TrustServerCertificate
  "sslmode":          "require",     # PostgreSQL
  "auth_db":          "admin",       # MongoDB authentication database
  "gcp_instance":     "...",         # GCP Cloud SQL instance name
  "informix_server":  "informix",    # Informix INFORMIXSERVER env value
}

All engine-specific extra keys are declared in BlobExtras so that both writers
(configure.py) and readers (sqlcli.py, conn.py) can be statically checked.
"""
from __future__ import annotations

from typing import Any, TypedDict

from forgedb.cloudkit.http import ResourcePlan, delete_resource, get_or_none, raise_for_body


# ── Typed extras (engine-specific fields merged into the top-level blob) ──────

class BlobExtras(TypedDict, total=False):
    """Engine-specific fields written into the top-level conn blob via **extra."""
    # SQL Server
    trust:           bool    # TrustServerCertificate; read by conn.py + sqlcli
    # PostgreSQL
    sslmode:         str     # e.g. "require", "disable"
    # MongoDB
    auth_db:         str     # authentication database (default "admin")
    # GCP Cloud SQL
    gcp_instance:    str     # Cloud SQL instance name (used by firewall updater)
    # Informix
    informix_server: str     # INFORMIXSERVER value (default "informix")
    # Oracle / local VM extras passed through
    configure_host:  str
    vm_fqdn_public:  str
    # Lifecycle / TTL (written by all cloud providers; used by forgedb reap)
    remove_after:    str     # YYYY-MM-DD UTC; empty string means no expiry
    # Provisioning health (container paths only)
    ready_at:        str     # ISO-8601 UTC when readiness was last confirmed; absent = never confirmed
    # Podman identity (container paths)
    instance_id:     str
    podman_container: str
    podman_volume:   str     # data volume name; always container + "-data" (names.db_names contract)
    location:        str
    parent_vm:       str
    reachability:    dict


# ── Cloud sub-dict TypedDict ──────────────────────────────────────────────────

class BlobCloud(TypedDict, total=False):
    provider:        str    # "azure" | "aws" | "gcp" | "local"
    location:        str    # primary region / location string
    # Azure
    subscription_id: str
    resource_group:  str
    tenant_id:       str
    # AWS
    region:          str
    profile:         str
    vpc_id:          str
    # GCP (also uses "region" above)
    project:         str


# ── Typed accessor helpers (use these in readers to avoid raw .get() mistakes) -

def blob_cloud(blob: dict) -> BlobCloud:
    """Return the typed cloud sub-dict from a blob."""
    from typing import cast
    c = blob.get("cloud")
    return cast(BlobCloud, c) if isinstance(c, dict) else cast(BlobCloud, {})


def blob_extra(blob: dict, key: str, default: Any = None) -> Any:
    """Read an engine-specific extra field by its canonical BlobExtras key."""
    return blob.get(key, default)


def require_instance_id(blob: dict) -> str:
    """Return blob instance_id; hard error if missing (clean-slate schema)."""
    iid = blob.get("instance_id")
    if not iid:
        raise SystemExit(
            "Conn blob missing required field 'instance_id'. "
            "Wipe secrets and reprovision (see docs/architecture-ssot.md)."
        )
    sn = blob.get("server_name")
    if sn and sn != iid:
        raise SystemExit(
            f"Conn blob instance_id/server_name mismatch: {iid!r} vs {sn!r}"
        )
    return str(iid)


def require_podman_container(blob: dict) -> str:
    """Return podman_container from blob; hard error if missing."""
    pc = blob.get("podman_container")
    if not pc:
        raise SystemExit(
            "Conn blob missing required field 'podman_container'. "
            "Wipe secrets and reprovision (see docs/architecture-ssot.md)."
        )
    return str(pc)


def podman_volume_from_blob(blob: dict) -> str:
    """Return podman_volume from blob, falling back to the derived name for old blobs.

    New blobs (written after this field was added) have an explicit
    ``podman_volume`` field set by ``finalize_podman_blob``.  Old blobs that
    predate the field derive the volume name using the same convention that
    ``names.db_names()`` uses: ``container + "-data"``.

    Callers should prefer this over re-deriving the name inline so there is
    exactly one place where the fallback derivation lives.
    """
    v = blob.get("podman_volume")
    if v:
        return str(v)
    # COMPAT: blobs written before podman_volume was added (pre Jun-2026).
    # Remove once all existing blobs have been reprovisioned and carry the field.
    pc = blob.get("podman_container", "")
    return f"{pc}-data" if pc else ""


# ── Conn blob builder ─────────────────────────────────────────────────────────

def _policy_username(policy: Any | None, logical_id: str) -> str:
    if policy is None:
        return logical_id
    return policy.db_username(logical_id)


def lfc_routing(lfc_pws: dict[str, str], credential_policy: Any | None = None) -> dict:
    """Standard routing sub-dict for a v2 LfcCredential."""
    return {
        "public": {
            "user": _policy_username(credential_policy, "lfc_user_public"),
            "logical_user": "lfc_user_public",
            "password": lfc_pws["lfc_user_public"],
        },
        "png": {
            "user": _policy_username(credential_policy, "lfc_user_png"),
            "logical_user": "lfc_user_png",
            "password": lfc_pws["lfc_user_png"],
        },
    }


def lfc_users(
    lfc_pws: dict[str, str],
    catalog: str,
    schema: str,
    replication_mode: str,
    credential_policy: Any | None = None,
) -> dict:
    """Standard users sub-dict for a v2 LfcCredential."""
    return {
        k: {
            "user": _policy_username(credential_policy, k),
            "password": lfc_pws[k],
            "catalog": catalog,
            "schema": schema,
            "replication_mode": replication_mode,
        }
        for k in lfc_pws
    }


def make_lfc_conn_blob(
    host_fqdn: str,
    port: int,
    db_type: str,
    catalog: str,
    schema: str,
    replication_mode: str,
    access_type: str,
    cloud_provider: str,
    cloud_location: str,
    admin_user: str,
    admin_pw: str,
    admin_catalog: str | None,
    server_name: str,
    lfc_pws: dict[str, str],
    *,
    cloud_ctx: dict | None = None,
    service: str,               # required — use profile.service_short
    credential_policy: Any | None = None,
    **extra: Any,               # Must only contain keys declared in BlobExtras
) -> dict:
    """Assemble the v2 LfcCredential conn blob written to local secrets and Databricks.

    cloud_ctx merges into the "cloud" sub-dict so teardown targets the original account.
    extra must only contain keys declared in BlobExtras (trust, sslmode, auth_db, etc.).
    """
    dba: dict = {"user": admin_user, "password": admin_pw}
    if admin_catalog:
        dba["catalog"] = admin_catalog
    from typing import cast
    cloud = cast(BlobCloud, {"provider": cloud_provider, "location": cloud_location})
    if cloud_ctx:
        cloud.update(cast(BlobCloud, cloud_ctx))
    blob = {
        "version":          "v2",
        "host_fqdn":        host_fqdn,
        "port":             port,
        "db_type":          db_type,
        "catalog":          catalog,
        "schema":           schema,
        "replication_mode": replication_mode,
        "access_type":      access_type,
        "cloud":            cloud,
        "user":             _policy_username(credential_policy, "lfc_user"),
        "logical_user":     "lfc_user",
        "password":         lfc_pws["lfc_user"],
        "dba":              dba,
        "server_name":      server_name,
        "routing":          lfc_routing(lfc_pws, credential_policy),
        "users":            lfc_users(
            lfc_pws, catalog, schema, replication_mode, credential_policy,
        ),
        **extra,
    }
    blob["service"] = service
    return blob


# ── Unity Catalog connection ─────────────────────────────────────────────────

def ensure_uc_connection(
    dbx: Any,
    plan: ResourcePlan | None,
    conn_name: str,
    *,
    connection_type: str,
    host: str,
    port: int,
    user: str,
    password: str,
    extra_options: dict | None = None,
    comment: str = "",
    force: bool = False,
) -> None:
    """Idempotent create-or-skip (or recreate) for a Unity Catalog connection.

    plan    -- pass a ResourcePlan to register teardown; pass None for one-shot scripts.
    comment -- optional free-text stored on the connection (visible in Catalog Explorer).
               Conventionally a JSON pointer to the Databricks secret that holds the full
               credentials, e.g.
               ``{"secrets": {"scope": "lfcddemo", "key": "robert-lee-mysql-…"}}``
    force   -- when True, delete an existing connection and recreate it so that
               credential and comment changes are applied.
    """
    uc_url = f"/api/2.1/unity-catalog/connections/{conn_name}"
    existing = get_or_none(dbx, uc_url)

    def _delete() -> None:
        delete_resource(dbx, uc_url, label=f"UC connection '{conn_name}'")

    if plan is not None:
        plan.register(f"UC connection '{conn_name}'", _delete)
        if plan.destroying:
            return

    if existing is not None:
        if not force:
            print(f"==> UC connection '{conn_name}' already exists - skipping")
            return
        _delete()
        print(f"==> Deleted UC connection '{conn_name}' (recreating)")

    options: dict[str, str] = {
        "host": host, "port": str(port), "user": user, "password": password,
        **(extra_options or {}),
    }
    body: dict = {"name": conn_name, "connection_type": connection_type, "options": options}
    if comment:
        body["comment"] = comment
    raise_for_body(dbx.post("/api/2.1/unity-catalog/connections", json=body))
    print(f"==> Created UC connection '{conn_name}'")

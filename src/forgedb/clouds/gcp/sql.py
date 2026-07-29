"""
GCP Cloud SQL helpers: instance lifecycle, operations polling, users, databases.

GCP Cloud SQL async model: mutations return an operation with a "name" field.
Poll that operation until {"status": "DONE"}, then surface any {"error": ...}.
"""
from __future__ import annotations

from forgedb.cloudkit.http import done_when, log_create, poll_until, raise_for_body

SQL_BASE = "https://sqladmin.googleapis.com/sql/v1beta4"


_GCP_SQL_DONE = done_when(
    "status", "DONE",
    error_when_fn=lambda j: (
        (j.get("error", {}).get("errors") or [{}])[0].get("message")
    ),
)


def instance_url(project: str, instance: str) -> str:
    return f"{SQL_BASE}/projects/{project}/instances/{instance}"


def instances_url(project: str) -> str:
    return f"{SQL_BASE}/projects/{project}/instances"


gcp_instance_url = instance_url
gcp_instances_url = instances_url


# ── Operations ───────────────────────────────────────────────────────────────

def poll_gcp_op(gcp, project: str, op_name: str, label: str = "", timeout: int = 1200) -> dict:
    """Poll a Cloud SQL operation to DONE.

    op_name may be a full resource name ("projects/<p>/operations/<id>") or
    just the UUID.
    """
    if op_name.startswith("projects/"):
        op_url = f"{SQL_BASE}/{op_name}"
    else:
        op_url = f"{SQL_BASE}/projects/{project}/operations/{op_name}"

    return poll_until(
        lambda: raise_for_body(gcp.get(op_url)).json(),
        _GCP_SQL_DONE,
        interval=10, timeout=timeout,
        label=label or op_name,
        progress_fn=lambda j: j.get("status", ""),
    )


# ── Instances ────────────────────────────────────────────────────────────────

def gcp_instance_get(gcp, project: str, instance: str) -> dict | None:
    r = gcp.get(instance_url(project, instance))
    if r.status_code == 404:
        return None
    return raise_for_body(r).json()


def gcp_instance_ready(gcp, project: str, instance: str, label: str = "", timeout: int = 1200) -> dict:
    url = instance_url(project, instance)
    return poll_until(
        lambda: raise_for_body(gcp.get(url)).json(),
        done_when("state", "RUNNABLE", ["FAILED", "MAINTENANCE"]),
        interval=10, timeout=timeout,
        label=label or f"Cloud SQL '{instance}'",
        progress_fn=lambda j: j.get("state", ""),
    )


def delete_gcp_instance(gcp, project: str, instance: str) -> None:
    url = instance_url(project, instance)
    log_create("DELETE", url)
    r = gcp.delete(url)
    if r.status_code == 404:
        print(f"==> Cloud SQL '{instance}' already gone - skipping")
        return
    op = raise_for_body(r).json()
    poll_gcp_op(gcp, project, op["name"], label=f"delete '{instance}'", timeout=600)
    print(f"==> Deleted Cloud SQL instance '{instance}'")


def gcp_public_ip(gcp, project: str, instance: str) -> str:
    body = raise_for_body(gcp.get(instance_url(project, instance))).json()
    for addr in body.get("ipAddresses", []):
        if addr.get("type") == "PRIMARY":
            return addr["ipAddress"]
    raise RuntimeError(
        f"Cloud SQL '{instance}' has no PRIMARY IP address. "
        "Ensure the instance has a public IP enabled."
    )


# ── Stop / start ─────────────────────────────────────────────────────────────

def stop_gcp_instance(gcp, project: str, instance: str) -> None:
    """Stop via activationPolicy=NEVER. Storage charges continue."""
    body = raise_for_body(gcp.get(instance_url(project, instance))).json()
    policy = body.get("settings", {}).get("activationPolicy", "")
    if policy == "NEVER":
        print(f"==> Cloud SQL '{instance}' is already stopped (NEVER) - skipping")
        return
    op = raise_for_body(gcp.patch(
        instance_url(project, instance),
        json={"settings": {"activationPolicy": "NEVER"}},
    )).json()
    poll_gcp_op(gcp, project, op["name"], label=f"stop '{instance}'")
    print(f"==> Stopped Cloud SQL '{instance}'. Use --start to resume.")


def start_gcp_instance(gcp, project: str, instance: str) -> None:
    body = raise_for_body(gcp.get(instance_url(project, instance))).json()
    policy = body.get("settings", {}).get("activationPolicy", "")
    if policy == "ALWAYS":
        print(f"==> Cloud SQL '{instance}' is already running (ALWAYS) - skipping")
        return
    op = raise_for_body(gcp.patch(
        instance_url(project, instance),
        json={"settings": {"activationPolicy": "ALWAYS"}},
    )).json()
    poll_gcp_op(gcp, project, op["name"], label=f"start '{instance}'")
    print(f"==> Started Cloud SQL '{instance}'.")


# ── Users + databases ────────────────────────────────────────────────────────

def gcp_upsert_user(
    gcp, project: str, instance: str, user: str, password: str,
    *, host: str = "%",
) -> None:
    """Create or update a Cloud SQL user password.

    The GCP Users API uses ``?name=`` (and ``?host=`` for MySQL) as query
    parameters for both PUT (update) and identifies the user — NOT a path
    segment.  ``raise_for_body`` is called on every mutating request so
    silent 4xx failures are surfaced immediately.
    """
    url = f"{SQL_BASE}/projects/{project}/instances/{instance}/users"
    users = raise_for_body(gcp.get(url)).json().get("items", [])

    # host="" disables the host param (SQL Server users have no host concept).
    params_base: dict = {"name": user}
    if host:
        params_base["host"] = host
    body = {"name": user, "password": password}
    if host:
        body["host"] = host

    if any(u["name"] == user for u in users):
        op = raise_for_body(gcp.put(url, params=params_base, json=body)).json()
        if "name" in op:
            poll_gcp_op(gcp, project, op["name"], label=f"update user '{user}'")
        print(f"==> Updated user '{user}' on Cloud SQL '{instance}'")
    else:
        log_create("POST", url, body)
        op = raise_for_body(gcp.post(url, json=body)).json()
        if "name" in op:
            poll_gcp_op(gcp, project, op["name"], label=f"create user '{user}'")
        print(f"==> Created user '{user}' on Cloud SQL '{instance}'")


def gcp_ensure_database(
    gcp, project: str, instance: str, db_name: str,
    charset: str = "utf8mb4", collation: str = "utf8mb4_unicode_ci",
) -> None:
    url = f"{SQL_BASE}/projects/{project}/instances/{instance}/databases/{db_name}"
    r = gcp.get(url)
    if r.status_code == 200:
        print(f"==> Database '{db_name}' already exists - skipping")
        return
    body: dict = {"name": db_name}
    if charset:
        body["charset"] = charset
    if collation:
        body["collation"] = collation
    _db_url = f"{SQL_BASE}/projects/{project}/instances/{instance}/databases"
    log_create("POST", _db_url, body)
    op = raise_for_body(gcp.post(_db_url, json=body)).json()
    if "name" in op:
        poll_gcp_op(gcp, project, op["name"], label=f"create database '{db_name}'")
    print(f"==> Created database '{db_name}' on '{instance}'")

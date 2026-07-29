"""
Unified resource removal — ``forgedb rm <name>``.

Resolves *name* against local secrets (instance_id, podman_container, or
filename), classifies the resource from blob fields, and dispatches to the
correct provider teardown.  Orphan Podman containers (no conn blob) are removed
by container name using the same lifecycle path as ``--server <container>``.
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

from forgedb.cloudkit import SECRETS_STORE as _SECRETS_STORE
from forgedb.container.names import looks_like_container_name, parse_container_name
from forgedb.core import local_secrets as lsec
from forgedb.core.blob import blob_cloud
from forgedb.core.state import resolve_local_scope
from forgedb.engines import get_profile
from forgedb.matrix import MatrixEntry, find as matrix_find


@dataclass(frozen=True)
class ResolvedResource:
    kind: str           # vm | podman | remote_vm | cloud
    secret_name: str
    blob: dict | None
    engine: str
    cloud: str
    container: str = ""


def _engine_from_blob(blob: dict) -> str:
    from forgedb.container.names import _SERVICE_TO_ENGINE  # noqa: PLC2701

    service = blob.get("service", "")
    if service:
        return _SERVICE_TO_ENGINE.get(str(service), str(service))
    return get_profile(str(blob.get("db_type", "mysql"))).name


def _matrix_entry(blob: dict) -> MatrixEntry:
    engine = _engine_from_blob(blob)
    cloud = blob_cloud(blob).get("provider", "")
    access = blob.get("access_type", "")

    if blob.get("db_type") == "vmp":
        raise SystemExit("internal: VM blob should not reach _matrix_entry")

    if cloud == "local" or blob.get("podman_container") or blob.get("reachability"):
        # One podman provider handles local and remote hosts alike.
        entry = matrix_find(engine, "podman")
        if entry:
            return entry
        raise SystemExit(f"No matrix entry for {engine!r} on 'podman'")

    if cloud == "aws":
        key = "aurora_aws" if (blob.get("cloud") or {}).get("aurora") else "aws"
    elif cloud == "gcp":
        key = "gcp"
    elif cloud == "azure":
        if access == "vm":
            key = "azure_vm"
        else:
            profile = get_profile(engine)
            if profile.azure_mi and "managed-instance" in access.lower():
                key = "azure_sql_mi"
            elif profile.azure_flex:
                key = "azure"
            elif profile.azure_sql:
                key = "azure_sql"
            else:
                key = "azure"
    else:
        raise SystemExit(
            f"Cannot classify resource (cloud={cloud!r}, db_type={blob.get('db_type')!r}). "
            "Use engine-specific teardown."
        )

    entry = matrix_find(engine, key)
    if entry is None:
        raise SystemExit(f"No matrix entry for {engine!r} on {key!r}")
    return entry


def resolve_resource(name: str, scope: str) -> ResolvedResource | None:
    """Classify *name* from local secrets or container name pattern."""
    scope_dir = _SECRETS_STORE / scope
    resolved = lsec.resolve(scope, name) if scope_dir.exists() else None
    if resolved:
        secret_name, blob = resolved
        if blob.get("db_type") == "vmp":
            return ResolvedResource(
                kind="vm", secret_name=secret_name, blob=blob,
                engine="", cloud=str(blob.get("cloud", "azure")),
            )
        engine = _engine_from_blob(blob)
        provider = blob_cloud(blob).get("provider", "")
        if provider == "local" or blob.get("podman_container") or blob.get("reachability"):
            remote = bool(
                blob.get("parent_vm")
                or (blob.get("reachability") or {}).get("transport") in ("ssh_tunnel", "ssh_socket")
            )
            return ResolvedResource(
                kind="remote_vm" if remote else "podman",
                secret_name=secret_name, blob=blob, engine=engine, cloud=provider or "local",
                container=str(blob.get("podman_container") or ""),
            )
        return ResolvedResource(
            kind="cloud", secret_name=secret_name, blob=blob,
            engine=engine, cloud=provider,
        )

    if looks_like_container_name(name):
        ref = parse_container_name(name)
        assert ref is not None
        return ResolvedResource(
            kind="remote_vm" if ref.is_remote else "podman",
            secret_name="", blob=None, engine=ref.engine, cloud="local",
            container=name,
        )
    return None


def _infer_epoch(server_name: str) -> str:
    parts = server_name.rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit():
        return parts[1]
    return ""


def _import_provider(module_path: str) -> Any:
    return importlib.import_module(module_path)


def remove_resource(
    name: str,
    cfg: object,
    *,
    scope: str = "",
    delete_secret: bool = True,
) -> None:
    """Remove a forgedb resource by instance_id, container name, or VM secret name."""
    scope = scope or resolve_local_scope(cfg)
    res = resolve_resource(name, scope)
    if res is None:
        raise SystemExit(
            f"Cannot resolve '{name}' in scope '{scope}'.\n"
            "Pass instance_id (conn blob key), podman_container name, or VM secret name.\n"
            f"Available: {[n for n, _ in lsec.list_all(scope)]}"
        )

    print(f"==> [rm] {res.kind}  name={name!r}  secret={res.secret_name or '(none)'}")

    if res.kind == "vm":
        from forgedb.providers import vm_azure
        vm_azure.teardown(cfg, server=res.secret_name or name)
        return

    if res.kind in ("podman", "remote_vm"):
        entry = matrix_find(res.engine, "podman")
        if entry is None:
            raise SystemExit(f"No provider for engine {res.engine!r} on 'podman'")
        profile = get_profile(res.engine)
        provider = _import_provider(entry.provider_module)
        server = res.secret_name or res.container or name
        provider.teardown(
            profile, cfg, server=server, delete_secret=delete_secret,
        )
        return

    # Managed cloud database
    assert res.blob is not None
    entry = _matrix_entry(res.blob)
    profile = get_profile(res.engine)
    provider = _import_provider(entry.provider_module)
    instance_id = res.blob.get("instance_id") or res.secret_name
    epoch_pin = _infer_epoch(str(instance_id))
    provider.teardown(profile, cfg, epoch_pin=epoch_pin, delete_secret=delete_secret)

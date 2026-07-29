"""Canonical container and volume name builder for local Podman deployments.

Single source of truth — imported by forgedb.providers.podman so that every
code path that constructs a container or volume name uses the exact same
formula.

Legacy format (pre-unification, kept in container_names() for old code):
  {pfx}-{service}-{ver}-{source}-{target}-{epoch}

Unified format (post-unification, identity.resolve_podman_identity):
  {arm}-{service_segment}-{loc}-{epoch}
  where service_segment = {service}-{ver}-{source}  (source always present)
  e.g. robert-lee-mysql-8.0-dockerhub-local-1778687039
       robert-lee-mssql-2022-mcr-local-1778687039
       robert-lee-mssql-2012-dockerhub-local-1778687039
       robert-lee-pg-16-dockerhub-local-1778687039
       robert-lee-ora-23ai-gvenzl-local-1778687039
       robert-lee-ora-19c-oci-vm1779207800-1234

This is identical to the instance_id / n.server formula so one name covers
container, secret key, and --server argument — matching VM and cloud DB names.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# Podman defaults kernel hostname to the container name.  Oracle rejects
# underscores; Informix rejects dots in DBSERVERNAME.  Version keys in
# engines.yaml should use hyphens (19c-amd64), but normalize defensively.
_VER_UNSAFE = re.compile(r"[_]")


def _hostname_safe_ver(ver: str) -> str:
    return _VER_UNSAFE.sub("-", ver)


def container_names(
    pfx: str,
    service: str,
    ver: str,
    source: str,
    target: str,
    epoch: int,
) -> tuple[str, str]:
    """Return (container_name, data_volume_name) for a local Podman deployment.

    Parameters
    ----------
    pfx     Normalized user prefix — pass ``state.user_prefix`` (already
            normalized by ``cloudkit.identity.normalize_prefix``).
    service Engine service short name: ``mysql``, ``pg``, ``mssql``, ``ora``,
            ``db2``, ``ifx``, ``mongo``, ``mariadb``.
    ver     Major version alias from engines.yaml (``ver.major``): ``8.0``,
            ``16``, ``19c``, ``23ai``, ``2022``, …
    source  Source token embedded by ``provider.podman.provision()`` via
            ``operator.image_source()``.  Oracle uses ``"gvenzl"`` (default)
            or ``"oci"`` (explicit).  All other engines use ``""`` (empty),
            which produces a double-dash segment in the name.  Do NOT pass
            the registry label (e.g. ``"mcr"``, ``"dockerhub"``) here — those
            are for snapshot filenames only (``vol_snapshot_name``).
    target  Always ``host-{location}`` where ``location`` comes from
            ``pod_location()`` in ``container/identity.py``:
            ``host-local`` (local machine), ``host-vm-{epoch}`` (remote VM),
            ``host-{ip-slug}`` (BYO IP).  Containers on different remote
            machines produce distinct names via distinct epoch values.
    epoch   Integer epoch — from ``state.epoch(epoch_pin)``.

    Returns
    -------
    (container, volume)
        Both names are safe DNS labels and valid Linux hostnames (no underscores).
        ``volume`` is ``container + "-data"``.

    Raises
    ------
    ValueError
        If the resulting container name exceeds 63 characters after prefix
        normalization.  Shorten ``cfg.app.user_prefix`` to fix.
    """
    from forgedb.cloudkit.identity import normalize_prefix
    safe_pfx = normalize_prefix(pfx)
    safe_ver = _hostname_safe_ver(ver)
    server = f"{safe_pfx}-{service}-{safe_ver}-{source}-{target}-{epoch}"
    if len(server) > 63:
        raise ValueError(
            f"Container name {server!r} ({len(server)} chars) exceeds 63-char DNS label "
            f"limit after prefix normalisation (pfx={pfx!r} → {safe_pfx!r}). "
            "Shorten user_prefix in your cloudkit profile."
        )
    return server, f"{server}-data"


# ── Parse container / instance names (inverse of resolve_podman_identity) ────

# Longest-first so ``spark-uc`` matches before ``spark``.
_SERVICE_TOKENS: tuple[str, ...] = (
    "spark-uc", "mariadb", "mysql", "mssql", "mongo", "db2", "ifx", "ora", "pg", "spark",
)

_SERVICE_TO_ENGINE: dict[str, str] = {
    "mysql": "mysql", "mariadb": "mariadb", "pg": "postgres", "mssql": "sqlserver",
    "ora": "oracle", "db2": "db2", "ifx": "informix", "mongo": "mongodb",
    "spark": "spark", "spark-uc": "spark_uc",
}

# Matches the unified instance_id / container name:
#   {arm}-{service_segment}-{loc}-{epoch}
# where loc is "local" or "vm{digits}" (VM epoch with hyphens stripped).
_CONTAINER_SUFFIX = re.compile(
    r"^(?P<body>.+)-(?P<loc>local|vm\d+)-(?P<epoch>\d{8,})$"
)


@dataclass(frozen=True)
class ContainerRef:
    """Parsed fields from a forgedb Podman instance / container name."""
    name: str
    pfx: str
    service: str
    engine: str
    loc: str    # "local" or "vm{vm_epoch}" (vm epoch with hyphens stripped)
    epoch: int  # database epoch

    @property
    def is_remote(self) -> bool:
        return self.loc.startswith("vm")


def parse_container_name(name: str) -> ContainerRef | None:
    """Parse a forgedb container/instance name; return None if shape does not match.

    Matches the unified format ``{arm}-{service_segment}-{loc}-{epoch}``
    produced by ``resolve_podman_identity`` / ``CONVENTION.db_names``.
    ``service_segment`` is always ``{service}-{ver}-{source}`` — the source
    registry token is always present (e.g. ``mssql-2022-mcr``, ``pg-16-dockerhub``,
    ``ora-23ai-gvenzl``, ``mssql-2012-dockerhub``).
    """
    m = _CONTAINER_SUFFIX.match(name)
    if not m:
        return None
    epoch = int(m.group("epoch"))
    loc = m.group("loc")
    body = m.group("body")  # {arm}-{service_segment}

    for svc in _SERVICE_TOKENS:
        # Oracle-style: body = "{arm}-{svc}-{ver}-{source}" → find "-{svc}-"
        idx = body.find(f"-{svc}-")
        if idx >= 0:
            pfx = body[:idx]
            engine = _SERVICE_TO_ENGINE.get(svc, svc)
            return ContainerRef(
                name=name, pfx=pfx, service=svc, engine=engine,
                loc=loc, epoch=epoch,
            )
        # Plain service: body = "{arm}-{svc}" → ends with "-{svc}"
        if body.endswith(f"-{svc}"):
            pfx = body[: -(len(svc) + 1)]
            engine = _SERVICE_TO_ENGINE.get(svc, svc)
            return ContainerRef(
                name=name, pfx=pfx, service=svc, engine=engine,
                loc=loc, epoch=epoch,
            )
    return None


def looks_like_container_name(name: str) -> bool:
    """True when *name* matches the forgedb Podman instance/container name pattern."""
    return parse_container_name(name) is not None

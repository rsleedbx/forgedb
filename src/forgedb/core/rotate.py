"""
Password rotation for admin (DBA) and LFC users.

Two paths:
  Known-password  — current admin pw is stored and the connection succeeds.
                    ``ALTER USER`` / ``ALTER LOGIN`` / ``updateUser`` is used
                    for both admin and LFC rotations.
  Unknown-password — admin pw is empty or the connection fails.
                     ``cloud_reset_fn`` is called to force-reset the admin
                     password via the cloud API (ARM PATCH, RDS modify,
                     GCP Users API), then LFC users are rotated using the
                     new admin password.

Public API
----------
    rotate_server(scope, server_name, *, cloud_reset_fn, engine_rotate_fn,
                  can_connect_fn, dba_only, lfc_only) -> dict
    resolve_rotate_fns(blob, cfg, server_name, scope)
        -> (cloud_reset_fn, engine_rotate_fn, can_connect_fn)
"""
from __future__ import annotations

import importlib
from typing import Callable


def rotate_server(
    scope: str,
    server_name: str,
    *,
    cloud_reset_fn: Callable[[str], None],
    engine_rotate_fn: Callable[[dict, dict[str, str]], None],
    can_connect_fn: Callable[[dict], bool],
    dba_only: bool = False,
    lfc_only: bool = False,
    users: list[str] | None = None,
    force_known_admin: bool = False,
    blob: dict | None = None,
) -> dict:
    """Rotate admin and/or LFC user passwords for *server_name*.

    Parameters
    ----------
    scope
        Local secrets scope (e.g. ``"forgedb"``).
    server_name
        Key in the local secrets store.
    cloud_reset_fn
        Called as ``cloud_reset_fn(new_pw)`` when the admin password is
        unknown or stale.  Must raise on failure.  Not called when
        ``lfc_only=True``.
    engine_rotate_fn
        Called as ``engine_rotate_fn(blob, {user: new_pw})`` to execute the
        engine-specific ``ALTER USER`` / ``ALTER LOGIN`` / ``updateUser``.
        *blob* must contain current DBA credentials for connecting.
    can_connect_fn
        Called as ``can_connect_fn(blob) -> bool`` to probe whether the current
        admin password (read from ``blob["dba"]["password"]``) still works.
        Returns ``False`` immediately (without a network call) when the password
        field is empty.
    dba_only
        Rotate admin password only; skip LFC users.
    lfc_only
        Rotate LFC users only; skip admin password rotation.  Requires the
        admin password to be known (connection must succeed).
    users
        Explicit list of usernames to rotate.  When provided, only those users
        are rotated; ``dba_only`` / ``lfc_only`` are ignored for the LFC subset.
        The DBA user is included only if it appears in this list.  Defaults to
        all LFC users (and the DBA user unless ``lfc_only=True``).
    blob
        Optional pre-loaded conn blob.  When supplied it is used directly and
        no ``lsec.read`` is performed.  Use this when the caller has just
        written a fresh blob whose passwords may not yet be retrievable from
        the credential service (e.g. immediately after a cloud API password
        reset in ``forgedb recover``).

    Returns
    -------
    dict
        The updated conn blob (passwords replaced in-memory and written to
        the local secrets store).

    Raises
    ------
    KeyError
        If no conn blob exists for *server_name* in *scope*.
    RuntimeError
        If the admin password is unknown and ``lfc_only=True`` (cannot
        connect to run ALTER USER without a working admin password).
    """
    from forgedb.core import local_secrets as lsec
    from forgedb.core.names import LFC_USERS
    from forgedb.core.state import gen_password

    if blob is None:
        blob = lsec.read(scope, server_name)
    if not isinstance(blob, dict):
        raise KeyError(f"No conn blob found for '{server_name}' in scope '{scope}'")

    dba        = blob.get("dba", {})
    admin_user = dba.get("user", "")
    admin_pw   = dba.get("password", "")

    # ── Resolve which users to rotate ─────────────────────────────────────────
    user_filter: set[str] | None = set(users) if users else None
    rotate_dba = user_filter is None and not lfc_only or (
        user_filter is not None and admin_user in user_filter
    )
    lfc_targets = [
        u for u in LFC_USERS
        if user_filter is None or u in user_filter
    ] if not dba_only else []

    # ── Determine rotation path ────────────────────────────────────────────────
    # force_known_admin skips the connection probe — use when the caller just
    # set the admin password via the cloud API and knows it is correct.
    pw_known = force_known_admin or can_connect_fn(blob)

    needs_connection = rotate_dba or bool(lfc_targets)
    if needs_connection and not pw_known and lfc_only:
        raise RuntimeError(
            f"Cannot rotate LFC users for '{server_name}': "
            "admin password is unknown or stale.  "
            "Run without --lfc-only to trigger a cloud API reset first."
        )

    new_admin_pw = gen_password()

    if rotate_dba:
        if pw_known:
            print("==> [rotate] admin password known — rotating via engine SQL ...")
            engine_rotate_fn(blob, {admin_user: new_admin_pw})
        else:
            print("==> [rotate] admin password unknown/stale — resetting via cloud API ...")
            cloud_reset_fn(new_admin_pw)

        lsec.set_dba_password(scope, server_name, admin_user, new_admin_pw)
        blob.setdefault("dba", {})["password"] = new_admin_pw
        print(f"    admin password rotated for '{admin_user}'")

    if lfc_targets:
        new_lfc_pws = {user: gen_password() for user in lfc_targets}
        print(f"==> [rotate] rotating {len(lfc_targets)} LFC user password(s): {', '.join(lfc_targets)} ...")
        engine_rotate_fn(blob, new_lfc_pws)
        _update_lfc_passwords_in_blob(blob, new_lfc_pws)

    lsec.write(scope, server_name, blob)
    print(f"==> [rotate] done — passwords updated for '{server_name}'")
    return blob


def _update_lfc_passwords_in_blob(blob: dict, new_lfc_pws: dict[str, str]) -> None:
    """Replace all LFC password fields in *blob* in-place."""
    for user, pw in new_lfc_pws.items():
        # top-level shortcut (lfc_user only)
        if user == "lfc_user" and "password" in blob:
            blob["password"] = pw
        # users section
        if "users" in blob and user in blob["users"]:
            blob["users"][user]["password"] = pw
        # routing section
        if "routing" in blob:
            for role_key, user_key in (
                ("public", "lfc_user_public"),
                ("png",    "lfc_user_png"),
            ):
                if role_key in blob["routing"] and user == user_key:
                    blob["routing"][role_key]["password"] = pw


# ── Helper factories ──────────────────────────────────────────────────────────

def _get_engine_rotate_fn(
    db_type: str,
) -> Callable[[dict, dict[str, str]], None]:
    """Return the ``rotate_users`` callable for the given ``db_type``."""
    _module_map: dict[str, str] = {
        "mysql":      "forgedb.engines.mysql.rotate",
        "mariadb":    "forgedb.engines.mariadb.rotate",
        "postgresql": "forgedb.engines.postgres.rotate",
        "sqlserver":  "forgedb.engines.sqlserver.rotate",
        "oracle":     "forgedb.engines.oracle.rotate",
        "mongodb":    "forgedb.engines.mongodb.rotate",
        "db2":        "forgedb.engines.db2.rotate",
        "informix":   "forgedb.engines.informix.rotate",
    }
    module_path = _module_map.get(db_type)
    if not module_path:
        raise NotImplementedError(
            f"Password rotation not supported for db_type={db_type!r}"
        )
    mod = importlib.import_module(module_path)
    return mod.rotate_users  # type: ignore[no-any-return]


def _get_cloud_reset_fn(
    blob: dict,
    cfg: object,
    server_name: str,
    scope: str = "forgedb",
) -> Callable[[str], None]:
    """Build a ``cloud_reset_fn(new_pw) -> None`` closure from blob + cfg."""
    from forgedb.core.blob import blob_cloud

    cloud    = blob_cloud(blob)
    provider = cloud.get("provider", "")
    service  = blob.get("service", "")

    if provider == "aws":
        from forgedb.providers import aws as _prov
        return lambda new_pw: _prov.reset_admin_password(cfg, server_name, new_pw)

    if provider == "gcp":
        from forgedb.providers import gcp as _prov  # type: ignore[assignment]
        _admin_user = blob.get("dba", {}).get("user", "root")
        return lambda new_pw: _prov.reset_admin_password(
            cfg, server_name, new_pw, admin_user=_admin_user
        )

    if provider == "azure":
        if service == "mssql-mi":
            from forgedb.providers import azure_sql_mi as _prov  # type: ignore[assignment]
            return lambda new_pw: _prov.reset_admin_password(cfg, server_name, new_pw)
        if service == "mssql":
            from forgedb.providers import azure_sql as _prov  # type: ignore[assignment]
            return lambda new_pw: _prov.reset_admin_password(cfg, server_name, new_pw)
        # MySQL Flexible and PostgreSQL Flexible both go through azure.py which
        # derives the ARM resource type from blob["service"] ("mysql" / "pg").
        if service in ("mysql", "pg", "mariadb", ""):
            from forgedb.providers import azure as _azure_prov
            return lambda new_pw: _azure_prov.reset_admin_password(cfg, server_name, new_pw)
        raise NotImplementedError(
            f"Azure password reset not implemented for service={service!r}. "
            "Add an explicit branch in _get_cloud_reset_fn."
        )

    if provider == "local":
        service = blob.get("service", "") or blob.get("db_type", "")
        if service in ("mssql", "sqlserver"):
            from forgedb.core import local_secrets as _lsec

            def _local_mssql_reset(new_pw: str) -> None:
                from forgedb.engines.sqlserver.configure import can_connect as _can
                from forgedb.engines.sqlserver.podman_op import (
                    change_sa_password_in_container,
                    reset_local_sa_password,
                )

                # Fast path: the caller may have passed a stale blob but lsec
                # always holds the actual current password.  If we can connect
                # with it, use ALTER LOGIN — no container restart required.
                real = _lsec.read(scope, server_name) or {}
                real = real if isinstance(real, dict) else {}
                real_pw    = real.get("dba", {}).get("password", "")
                real_host  = real.get("host_fqdn") or real.get("host", "127.0.0.1")
                real_port  = int(real.get("port", 1433))
                real_trust = real.get("trust", True)

                if real_pw and _can(real_host, real_port, "sa", real_pw,
                                    trust=real_trust):
                    change_sa_password_in_container(server_name, real_pw, new_pw)
                else:
                    # Truly lost — recreate the container via mssql-conf offline reset.
                    reset_local_sa_password(server_name, new_pw)
                # rotate_server writes the updated blob to lsec after this fn returns.

            return _local_mssql_reset

        # Other local engines have no programmatic reset path.
        def _local_reset(new_pw: str) -> None:
            raise NotImplementedError(
                f"Admin password for local container '{server_name}' is unknown "
                "and cannot be reset via a cloud API.  "
                "Run 'forgedb stop' then reset the password inside the container, "
                "or tear down and re-provision with 'forgedb teardown' + 'forgedb setup'."
            )
        return _local_reset

    raise NotImplementedError(
        f"Cloud API password reset not supported for provider={provider!r}.  "
        "Cannot rotate an unknown admin password."
    )


def _get_can_connect_fn(db_type: str) -> Callable[[dict], bool]:
    """Return a ``(blob) -> bool`` probe for the given db_type.

    The probe reads ``blob["dba"]["password"]`` internally.  It returns
    ``False`` immediately (no network call) when the password field is empty,
    matching the old ``bool(admin_pw) and can_connect_fn(blob, admin_pw)``
    guard without exposing the password as a separate parameter.
    """
    _module_map = {
        "mysql":      "forgedb.engines.mysql.configure",
        "mariadb":    "forgedb.engines.mariadb.configure",
        "postgresql": "forgedb.engines.postgres.configure",
        "sqlserver":  "forgedb.engines.sqlserver.configure",
        "oracle":     "forgedb.engines.oracle.configure",
        "mongodb":    "forgedb.engines.mongodb.configure",
        "db2":        "forgedb.engines.db2.configure",
        "informix":   "forgedb.engines.informix.configure",
    }

    def _probe(blob: dict) -> bool:
        mod_path = _module_map.get(db_type)
        if not mod_path:
            return False
        dba       = blob.get("dba", {})
        admin_pw  = dba.get("password", "")
        if not admin_pw:
            return False          # skip the network call for empty passwords
        mod        = importlib.import_module(mod_path)
        host       = blob.get("host_fqdn", "")
        port       = int(blob.get("port", 0))
        admin_user = dba.get("user", "")
        # blob["catalog"] is the connect-to database/service (PDB for Oracle, db for PG/MySQL).
        # dba["catalog"] may be engine-specific (e.g. Oracle CDB root service) — use as
        # fallback only.
        catalog    = blob.get("catalog") or dba.get("catalog", "")
        sslmode    = blob.get("sslmode", "")
        kwargs: dict[str, str] = {}
        if catalog:
            kwargs["catalog"] = catalog
        if sslmode:
            kwargs["sslmode"] = sslmode
        try:
            return bool(mod.can_connect(host, port, admin_user, admin_pw, **kwargs))
        except TypeError:
            # engine's can_connect does not accept one or more of the kwargs — retry
            # without sslmode, then without catalog
            try:
                return bool(mod.can_connect(host, port, admin_user, admin_pw,
                                            catalog=catalog) if catalog
                            else mod.can_connect(host, port, admin_user, admin_pw))
            except TypeError:
                try:
                    return bool(mod.can_connect(host, port, admin_user, admin_pw))
                except Exception:
                    return False
            except Exception:
                return False
        except Exception:
            return False

    return _probe


def resolve_rotate_fns(
    blob: dict,
    cfg: object,
    server_name: str,
    scope: str,
) -> tuple[
    Callable[[str], None],
    Callable[[dict, dict[str, str]], None],
    Callable[[dict], bool],
]:
    """Derive all three callables from a conn blob and config.

    Returns ``(cloud_reset_fn, engine_rotate_fn, can_connect_fn)``.
    """
    db_type = blob.get("db_type", "")
    engine_rotate_fn = _get_engine_rotate_fn(db_type)
    can_connect_fn   = _get_can_connect_fn(db_type)
    cloud_reset_fn   = _get_cloud_reset_fn(blob, cfg, server_name, scope=scope)
    return cloud_reset_fn, engine_rotate_fn, can_connect_fn

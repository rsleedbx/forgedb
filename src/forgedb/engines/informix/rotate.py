"""Informix password rotation — not supported via SQL."""
from __future__ import annotations


def rotate_users(conn_blob: dict, new_passwords: dict[str, str]) -> None:  # noqa: ARG001
    """Raise NotImplementedError — Informix uses OS-level authentication.

    Informix passwords are managed by the host OS (PAM / ``chpasswd``), so
    SQL-based rotation is not supported.  To rotate passwords on a local
    Podman Informix container, use ``podman exec … chpasswd`` instead.
    """
    raise NotImplementedError(
        "Password rotation via SQL is not supported for Informix.  "
        "Informix uses OS-level authentication (PAM).  "
        "To rotate passwords on a local container, run: "
        "podman exec <container> bash -c \"echo 'user:newpw' | chpasswd\""
    )

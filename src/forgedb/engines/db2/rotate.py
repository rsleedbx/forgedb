"""DB2 password rotation — not supported via SQL."""
from __future__ import annotations


def rotate_users(conn_blob: dict, new_passwords: dict[str, str]) -> None:  # noqa: ARG001
    """Raise NotImplementedError — DB2 uses OS-level authentication.

    DB2 passwords are managed by the host OS (not via SQL), so SQL-based
    rotation is not supported.  To rotate passwords on a local Podman DB2
    container, use ``podman exec … chpasswd`` instead.
    """
    raise NotImplementedError(
        "Password rotation via SQL is not supported for DB2.  "
        "DB2 uses OS-level authentication.  "
        "To rotate passwords on a local container, run: "
        "podman exec <container> bash -c \"echo 'user:newpw' | chpasswd\""
    )

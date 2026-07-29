"""Informix image paths and server names for the icr 14.10 developer image."""
from __future__ import annotations

# forgedb version alias 14.10 → APP_VERSION inside the image (naming-conventions.md)
INFORMIXDIR = "/opt/ibm/informix/v15.0.1.0.3"

# onconfig.std DBSERVERNAME; conn blob informix_server and informix_db server=
INFORMIXSERVER = "informix"

# Podman default hostname = container name (contains "14.10" dot) → Bad DBSERVERNAME
CONTAINER_HOSTNAME = "informixoltp"


def informix_env_dict() -> dict[str, str]:
    """Env vars for dbaccess / podman exec as non-informix OS users."""
    return {
        "INFORMIXDIR": INFORMIXDIR,
        "INFORMIXSERVER": INFORMIXSERVER,
        "PATH": f"{INFORMIXDIR}/bin:/usr/local/bin:/usr/bin:/bin",
    }


def informix_env_exports() -> str:
    """Shell export prefix for dbaccess one-liners inside the container."""
    return (
        f"export INFORMIXDIR={INFORMIXDIR} && "
        f"export PATH=$INFORMIXDIR/bin:$PATH && "
        f"export INFORMIXSERVER={INFORMIXSERVER} && "
        "export ONCONFIG=onconfig && "
    )


def informix_env_shell_prefix() -> str:
    """Space-separated env prefix for `env KEY=val ... command`."""
    return " ".join(f"{k}={v}" for k, v in informix_env_dict().items())

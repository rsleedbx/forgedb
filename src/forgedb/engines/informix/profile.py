"""Informix EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.informix.configure import configure


# The IBM Informix image ships /etc/nsswitch.conf with "sss" as the first
# source for passwd/shadow/group.  "sss" (SSSD) is not running inside the
# container, so NSS lookups stall and PAM account management fails:
#   "sudo: PAM account management error: Authentication service cannot
#    retrieve authentication info"
# The IBM init script's SED() wrapper uses "sudo sed -i", so every config
# substitution (including DBSERVERNAME in onconfig) silently fails → oninit
# reports "Bad DBSERVERNAME" and Informix goes offline.
#
# Fix: inject a one-line pre-entrypoint shim that rewrites nsswitch.conf to
# use "files" before "sss" (matching the pattern that works on Podman Machine
# on macOS where the kernel handles the sss fallback differently).
_ENTRYPOINT_SHIM = (
    "set -e; "
    # 1. Remove 'sss' from nsswitch.conf so NSS passwd/group lookups fall
    #    through to /etc/passwd and /etc/group directly.  Uses a temp-file +
    #    cp approach because sed -i tries to create temp files in the same
    #    directory, which may fail on some overlay layers.
    "sed 's/^passwd:.*/passwd:     files systemd/;"
    "s/^shadow:.*/shadow:     files/;"
    "s/^group:.*/group:      files systemd/' "
    "/etc/nsswitch.conf > /tmp/nsswitch.conf && cp /tmp/nsswitch.conf /etc/nsswitch.conf; "
    # 2. Replace PAM configs that reference pam_sss.so with pam_permit.so.
    #    SSSD is not running inside this container, so pam_sss.so fails with
    #    'Authentication service cannot retrieve authentication info'.  This
    #    breaks both 'sudo sed -i' (IBM SED() wrapper, used for every ONCONFIG
    #    UPDATE — if it fails DBSERVERNAME stays empty → Bad DBSERVERNAME) and
    #    'chpasswd' (used to set OS user passwords for Informix auth).
    #    We use 'printf >' (overwrite) rather than 'sed -i' (in-place) because
    #    sed -i writes a temp file in /etc/pam.d/ which can fail on some kernels
    #    even as root on an overlay filesystem.
    "P='#%%PAM-1.0\\naccount sufficient pam_permit.so\\n"
    "auth sufficient pam_permit.so\\n"
    "password sufficient pam_permit.so\\n"
    "session optional pam_permit.so\\n'; "
    "printf \"$P\" > /etc/pam.d/sudo; "
    "printf \"$P\" > /etc/pam.d/chpasswd; "
    "printf \"$P\" > /etc/pam.d/system-auth; "
    "printf \"$P\" > /etc/pam.d/password-auth; "
    # The 'other' service is the fallback used by Informix (no /etc/pam.d/informix
    # exists by default); its default content is pam_deny.so which rejects all
    # remote logins.  Also create an explicit 'informix' service file so future
    # IBM image updates don't fall back to 'other'.
    "printf \"$P\" > /etc/pam.d/other; "
    "printf \"$P\" > /etc/pam.d/informix; "
    "exec /opt/ibm/scripts/dinit "
    "/opt/ibm/scripts/informix_entry.sh "
    "/opt/ibm/scripts/informix_stop.sh"
)


PROFILE = EngineProfile(
    name="informix",
    service_short="ifx",
    versions_key="informix",
    default_port=9088,
    default_admin="informix",
    cdc_kind="sqlrep",
    configure=configure,

    podman={
        "image_source": "icr",
        "container_port": 9088,
        "env": {
            "LICENSE": "accept",
            "DBNAME": "lfctest",
            "INFORMIX_PASSWORD_VAR": "INFORMIX_PASSWORD",
        },
        "privileged": True,
        "entrypoint": ["sh", "-c", _ENTRYPOINT_SHIM],
    },
)

"""MongoDB EngineProfile."""
from __future__ import annotations

from forgedb.engines.base import EngineProfile
from forgedb.engines.mongodb.configure import configure


# When --auth (enabled by MONGO_INITDB_ROOT_USERNAME) and --replSet are both
# active, mongod refuses to start without a --keyFile for inter-member auth:
#   "BadValue: security.keyFile is required when authorization is enabled
#    with replica sets"
# The official mongo image's docker-entrypoint.sh strips --keyFile during the
# temp-mongod init phase (lines that call _mongod_hack_ensure_no_arg_val
# --keyFile), so the keyFile is only consulted by the real mongod that runs
# after init. We pre-create the keyFile in /etc with a fresh random value on
# first boot, chmod 400, and chown it to the mongodb user that gosu will drop
# to. The file lives in the container's writable layer so it survives podman
# stop/start cycles. A new container (e.g. from an L2 volume snapshot) gets a
# fresh keyFile, which is fine for a single-member replica set.
_KEYFILE_PATH = "/etc/mongo-keyfile"
_ENTRYPOINT_SCRIPT = (
    f'set -e; KF={_KEYFILE_PATH}; '
    f'[ -s "$KF" ] || head -c 32 /dev/urandom | base64 | tr -d "\\n" > "$KF"; '
    f'chmod 400 "$KF"; '
    f'chown mongodb:mongodb "$KF" 2>/dev/null || true; '
    f'exec /usr/local/bin/docker-entrypoint.sh "$@"'
)


PROFILE = EngineProfile(
    name="mongodb",
    service_short="mongo",
    versions_key="mongodb",
    default_port=27017,
    default_admin="admin",
    cdc_kind="change_streams",
    configure=configure,

    podman={
        "image_source": "dockerhub",
        "container_port": 27017,
        "env": {
            "MONGO_INITDB_ROOT_USERNAME_VAR": "MONGO_INITDB_ROOT_USERNAME",
            "MONGO_INITDB_ROOT_PASSWORD_VAR": "MONGO_INITDB_ROOT_PASSWORD",
        },
        "entrypoint": ["sh", "-c", _ENTRYPOINT_SCRIPT, "mongo-keyfile-shim"],
        "cmd_args": [
            "--replSet", "rs0",
            "--bind_ip_all",
            "--keyFile", _KEYFILE_PATH,
        ],
        "stop_before_snapshot": True,
    },
)

"""forgedb - multi-cloud, multi-engine database provisioning for LakeFlow Connect."""
from __future__ import annotations

import os

SERVICE_NAME = "forgedb"
SERVICE_DESCRIPTION = """\
Database provisioning for LakeFlow Connect.

## Rules — always follow these

1. **Use MCP tools for everything.** Never call `podman`, `forgedb`, or any CLI
   directly. Never read or write secret files under `~/.forgedb2/secrets/` or
   any other local path. All provisioning, lifecycle, and credential operations
   must go through the tools exposed by this server.

2. **Use MCP resources for discovery.** To find what engines are available, what
   instances are running, or what the recent history looks like, read the
   `forgedb://engines/available`, `forgedb://history/recent`, or other
   `forgedb://` resources — do not shell out or read files to get this
   information.

3. **Never construct secret blobs manually.** Connection credentials and instance
   metadata are managed by `setup_*` tools and stored internally. Use
   `push_credentials` to move them to Databricks. Use `ping_connection` to
   verify connectivity. Never write JSON to `~/.forgedb2/` yourself.

4. **Never directly address Podman.** Do not run `podman ps`, `podman inspect`,
   `podman exec`, or any other Podman command. Use `list_running_containers`,
   `start_*`, `stop_*`, `teardown_*`, and `setup_*` tools instead.

5. **Idempotency.** `setup_*` tools are idempotent — calling them again on an
   existing instance reconfigures without recreating data. Use `recreate` only
   when a full rebuild is explicitly requested.
"""

__version__ = "0.2.3"

# Disable the Ryuk reaper for all testcontainers usage in forgedb.
# Ryuk kills containers on process exit — useful for test isolation in CI but
# incompatible with forgedb's long-lived provisioning containers and its own
# teardown lifecycle.  Set here at import time so it applies before any
# testcontainers module instantiates its DockerClient.
os.environ.setdefault("TESTCONTAINERS_RYUK_DISABLED", "true")

__all__ = ["SERVICE_NAME", "SERVICE_DESCRIPTION", "__version__"]

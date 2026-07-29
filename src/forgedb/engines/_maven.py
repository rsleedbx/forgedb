"""Maven repo resolution for Spark container JAR / package downloads.

Stdlib-only (no forgedb imports) so the spark / spark_uc ``_cmd.py`` modules can
import it without re-introducing the circular import they are structured to
avoid (both are imported by their ``podman_op.py`` and by ``providers/context.py``).

Config-as-data, resolved inside the container
──────────────────────────────────────────────
The repo URL is NOT decided on the provisioning laptop and is NEVER baked into
the command. The container resolves it from its OWN ``FORGEDB_MAVEN_REPO`` env,
defaulting to public Maven Central:

  • Remote Azure / AWS / GCP VM — public Maven Central is reachable, so the
    default is used and nothing extra is required.
  • A VM (or local run) that needs an internal proxy — the proxy URL is carried
    as *data* on the ``vmp`` blob (``maven_proxy``, set via
    ``setup-remote --maven-proxy``) and injected into the container as
    ``-e FORGEDB_MAVEN_REPO=<url>`` at provision time.

This keeps forgedb source free of any site-specific proxy URL (only the neutral
public default lives here) and maps 1:1 onto a later Ansible port: the blob
field is the inventory var and the container env is the ``environment:`` keyword.
"""
from __future__ import annotations

PUBLIC_MAVEN_CENTRAL = "https://repo1.maven.org/maven2"

# Name of the env var set ON THE CONTAINER (via ``-e``) that the JAR download
# step reads. This is container-side configuration, not a host environment
# variable: forgedb never reads it from its own process env.
MAVEN_REPO_ENV = "FORGEDB_MAVEN_REPO"


def maven_container_env(repo: str = "") -> dict[str, str]:
    """Container ``-e`` contribution for the Maven repo, or ``{}`` when *repo* is
    empty (container then uses the public default).

    *repo* is the value carried as data on the vmp blob (``maven_proxy``). It is
    passed in explicitly — no host environment variable is consulted — so the
    result is identical under the CLI and the MCP server. Merge the result into
    the engine's container ``env`` dict.
    """
    repo = (repo or "").strip().rstrip("/")
    return {MAVEN_REPO_ENV: repo} if repo else {}


def maven_proxy_shell(var: str = "PROXY") -> str:
    """Return a shell fragment that sets ``$var`` to the Maven repo URL.

    Resolution happens inside the container from its own environment:
    ``$FORGEDB_MAVEN_REPO`` if injected (see module docstring), else public
    Maven Central. No laptop configuration is read and no site-specific URL is
    baked — the only literal here is the neutral public default.

    The fragment ends with ``' && '`` so it chains directly into the existing
    container command string.
    """
    return (
        f'{var}="${{FORGEDB_MAVEN_REPO:-{PUBLIC_MAVEN_CENTRAL}}}" && '
        f'echo "[maven] repo: ${var}" && '
    )

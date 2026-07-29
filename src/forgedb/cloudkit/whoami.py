"""
forgedb.cloudkit.whoami — per-cloud REST identity probes.

Each ``whoami_*`` function makes one real REST API call to verify that the
configured credentials are valid and returns a ``WhoAmI`` dataclass.  No
subprocess / CLI calls — pure HTTP.

Clouds
------
  local       getpass.getuser()  (no REST call — always succeeds)
  azure       GET graph.microsoft.com/v1.0/me           → userPrincipalName
  databricks  GET {host}/api/2.0/preview/scim/v2/Me    → userName
  gcp         GET oauth2.googleapis.com/tokeninfo       → email
  aws         STS GetCallerIdentity                     → Arn

Usage
-----
    from forgedb.cloudkit.whoami import whoami_azure, WhoAmI

    r: WhoAmI = whoami_azure()
    print(r.identity)   # robert.lee@company.com

Or run directly to check all configured clouds:
    python -m forgedb.cloudkit.whoami
"""
from __future__ import annotations

import getpass
import os
import sys
from dataclasses import dataclass
from typing import Callable


@dataclass
class WhoAmI:
    """Identity result returned by every whoami_* probe."""
    cloud: str
    identity: str      # human-readable: email, ARN, OS username, etc.
    detail: str = ""   # extra context (host, account, subscription count, …)


def whoami_local() -> WhoAmI:
    """OS username — always available, no REST call."""
    from .identity import normalize_prefix
    user = getpass.getuser()
    return WhoAmI(cloud="local", identity=user,
                  detail=f"prefix={normalize_prefix(user)}")


def whoami_azure() -> WhoAmI:
    """GET graph.microsoft.com/v1.0/me → userPrincipalName.

    Also calls ARM /subscriptions to report how many subscriptions are visible.
    Requires ``az login`` (or any Azure CLI credential).
    """
    from .auth import arm_client, graph_client
    with graph_client() as graph:
        me = graph.get("/me").raise_for_status().json()
    upn = me.get("userPrincipalName") or me.get("mail") or me.get("id", "")
    with arm_client() as arm:
        subs = arm.get("/subscriptions",
                       params={"api-version": "2020-01-01"}).raise_for_status().json()
    sub_count = len(subs.get("value", []))
    return WhoAmI(cloud="azure", identity=upn,
                  detail=f"{sub_count} subscription(s)")


def whoami_databricks(profile: str = "DEFAULT") -> WhoAmI:
    """GET {host}/api/2.0/preview/scim/v2/Me → userName.

    Requires a valid Databricks CLI profile (``databricks auth login``).
    """
    from .auth import dbx_client
    with dbx_client(profile) as dbx:
        me = dbx.get("/api/2.0/preview/scim/v2/Me").raise_for_status().json()
    user = me.get("userName") or me.get("displayName") or ""
    return WhoAmI(cloud="databricks", identity=user,
                  detail=f"host={dbx.base_url}  profile={profile}")


def whoami_gcp() -> WhoAmI:
    """GET oauth2.googleapis.com/tokeninfo?access_token=… → email.

    Requires Application Default Credentials (``gcloud auth application-default login``).
    """
    from .auth import GCPAuth, gcp_client
    with gcp_client() as gcp:
        gcp_auth: GCPAuth = gcp.auth  # type: ignore[assignment]
        resp = gcp.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"access_token": gcp_auth.token},
            auth=None,
        ).raise_for_status().json()
    email = resp.get("email") or resp.get("sub", "")
    return WhoAmI(cloud="gcp", identity=email,
                  detail=f"scope={resp.get('scope', '')[:60]}")


def whoami_aws(profile: str | None = None) -> WhoAmI:
    """STS GetCallerIdentity → Arn.

    Requires configured AWS credentials (profile, env vars, or instance role).
    """
    from .auth import aws_session
    identity = aws_session(profile).client("sts").get_caller_identity()
    return WhoAmI(cloud="aws", identity=identity["Arn"],
                  detail=f"account={identity.get('Account', '')}")


# ── CLI entry-point ───────────────────────────────────────────────────────────

def main() -> None:
    """Print identity for every configured cloud; skip unconfigured ones."""
    dbx_profile = os.getenv("DBX_PROFILE", "DEFAULT")
    aws_profile  = os.getenv("AWS_PROFILE") or None

    probes: list[tuple[str, Callable[[], WhoAmI]]] = [
        ("local",      lambda: whoami_local()),
        ("azure",      lambda: whoami_azure()),
        ("databricks", lambda: whoami_databricks(dbx_profile)),
        ("gcp",        lambda: whoami_gcp()),
        ("aws",        lambda: whoami_aws(aws_profile)),
    ]

    _AUTH_SIGNALS = (
        "credential", "login", "auth", "token", "permission",
        "401", "403", "NoCredentials", "NoRegion",
        "not found", "not configured", "no profile",
    )

    failed = 0
    for name, fn in probes:
        try:
            r = fn()
            print(f"  {r.cloud:<12} {r.identity}   {r.detail}")
        except Exception as exc:
            msg = str(exc)
            if any(s.lower() in msg.lower() for s in _AUTH_SIGNALS):
                print(f"  {name:<12} not configured  ({exc})")
            else:
                print(f"  {name:<12} ERROR  {exc}")
                failed += 1

    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()

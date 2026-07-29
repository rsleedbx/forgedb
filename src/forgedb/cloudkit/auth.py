"""
forgedb.cloudkit.auth - httpx.Auth classes + client factories for Azure, Databricks, GCP, AWS.

Public:
    AzureAuth, AzureManagedIdentityAuth, DatabricksAuth, GCPAuth
    arm_client, graph_client, dbx_client, gcp_client
    aws_session (boto3.Session, not httpx)
    dbx_token_notebook (for in-notebook code)
"""
from __future__ import annotations

import contextlib
import logging
import time
import threading
from pathlib import Path

import httpx


# Heavy SDKs imported lazily so podman-only flows do not pay the cost.

class AzureAuth(httpx.Auth):
    """Bearer token auth for Azure REST APIs (ARM, Graph, etc.)."""

    def __init__(self, tenant_id: str | None = None,
                 resource: str = "https://management.azure.com/") -> None:
        from azure.identity import AzureCliCredential
        self._cred = AzureCliCredential(tenant_id=tenant_id) if tenant_id else AzureCliCredential()
        self._scope = resource.rstrip("/") + "/.default"

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self._cred.get_token(self._scope).token}"
        response = yield request
        if response.status_code == 401:
            request.headers["Authorization"] = f"Bearer {self._cred.get_token(self._scope).token}"
            yield request


class AzureManagedIdentityAuth(httpx.Auth):
    """Bearer token auth using Azure Managed Identity."""

    def __init__(self, resource: str = "https://management.azure.com/") -> None:
        from azure.identity import ManagedIdentityCredential
        self._cred = ManagedIdentityCredential()
        self._scope = resource.rstrip("/") + "/.default"

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self._cred.get_token(self._scope).token}"
        response = yield request
        if response.status_code == 401:
            request.headers["Authorization"] = f"Bearer {self._cred.get_token(self._scope).token}"
            yield request


class DatabricksAuth(httpx.Auth):
    """Bearer token auth for Databricks REST APIs (workspace or account-level)."""

    def __init__(self, profile: str = "DEFAULT") -> None:
        from databricks.sdk import WorkspaceClient
        self._profile = profile
        self._config = WorkspaceClient(profile=profile).config

    @property
    def host(self) -> str:
        return self._config.host.rstrip("/")

    @property
    def account_id(self) -> str:
        return self._config.account_id or ""

    def _resolve_headers(self) -> dict[str, str]:
        tok = self._config.token
        if tok:
            return {"Authorization": f"Bearer {tok}"}
        headers = self._config.authenticate()
        if not headers.get("Authorization", "").startswith("Bearer "):
            raise ValueError(
                f"Databricks profile '{self._profile}' returned no Bearer token "
                f"(auth_type={self._config.auth_type}). "
                f"Run: databricks auth login -p {self._profile}"
            )
        return headers

    def auth_flow(self, request):
        request.headers.update(self._resolve_headers())
        response = yield request
        if response.status_code == 401:
            request.headers.update(self._resolve_headers())
            yield request


def dbx_token_notebook() -> tuple[str, str]:
    """Inside Databricks notebooks only: (host, token) from dbutils."""
    import importlib
    dbutils = importlib.import_module("databricks.sdk.runtime").dbutils
    ctx = dbutils.notebook.entry_point.getDbutils().notebook().getContext()
    return ctx.apiUrl().get(), ctx.apiToken().get()


class GCPAuth(httpx.Auth):
    """Bearer token auth for GCP REST APIs using ADC."""

    def __init__(self, scopes: list[str] | None = None) -> None:
        import google.auth
        import google.auth.transport.requests
        if scopes is None:
            scopes = ["https://www.googleapis.com/auth/cloud-platform"]
        self._creds, _ = google.auth.default(scopes=scopes)
        self._transport = google.auth.transport.requests.Request()

    @property
    def token(self) -> str:
        if not self._creds.valid:
            self._creds.refresh(self._transport)
        return self._creds.token

    def auth_flow(self, request):
        request.headers["Authorization"] = f"Bearer {self.token}"
        response = yield request
        if response.status_code == 401:
            self._creds.refresh(self._transport)
            request.headers["Authorization"] = f"Bearer {self._creds.token}"
            yield request


def aws_session(profile: str | None = None):
    """Return a boto3 Session (SigV4 is handled per-request inside boto3)."""
    try:
        import boto3
        return boto3.Session(profile_name=profile)
    except ImportError as e:
        raise ImportError("pip install boto3") from e


_log = logging.getLogger(__name__)
_TIMINGS_FILE = Path.home() / ".cloudkit" / "timings.jsonl"
_request_start: dict[int, float] = {}
_timings_lock = threading.Lock()


def _log_request(request) -> None:
    with _timings_lock:
        _request_start[id(request)] = time.monotonic()
    _log.debug("-> %s %s", request.method, request.url)


def _log_response(response) -> None:
    with _timings_lock:
        start = _request_start.pop(id(response.request), None)
    elapsed_ms = round((time.monotonic() - start) * 1000) if start is not None else None
    _log.debug("<- %s %s  %.2fs", response.status_code, response.url,
               elapsed_ms / 1000 if elapsed_ms is not None else 0)

    if elapsed_ms is not None:
        import datetime
        import json as _json
        url = response.url
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "method": response.request.method,
            "host": str(url.host),
            "path": str(url.path),
            "status": response.status_code,
            "ms": elapsed_ms,
        }
        with contextlib.suppress(OSError):
            _TIMINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
            with _TIMINGS_FILE.open("a") as f:
                f.write(_json.dumps(entry) + "\n")


def _hooks(extra: dict | None = None) -> dict[str, list]:
    base: dict[str, list] = {"request": [_log_request], "response": [_log_response]}
    for k, v in (extra or {}).items():
        base.setdefault(k, []).extend(v)
    return base


def arm_client(tenant_id: str | None = None, **kwargs):
    """httpx.Client for Azure Resource Manager."""
    import httpx
    return httpx.Client(
        auth=AzureAuth(tenant_id=tenant_id),
        base_url="https://management.azure.com",
        timeout=kwargs.pop("timeout", httpx.Timeout(connect=10, read=120, write=30, pool=10)),
        limits=httpx.Limits(keepalive_expiry=20),
        event_hooks=_hooks(kwargs.pop("event_hooks", None)),
        **kwargs,
    )


def graph_client(tenant_id: str | None = None, **kwargs):
    """httpx.Client for Microsoft Graph."""
    import httpx
    return httpx.Client(
        auth=AzureAuth(tenant_id=tenant_id, resource="https://graph.microsoft.com/"),
        base_url="https://graph.microsoft.com/v1.0",
        timeout=kwargs.pop("timeout", 30),
        event_hooks=_hooks(kwargs.pop("event_hooks", None)),
        **kwargs,
    )


def dbx_client(profile: str = "DEFAULT", **kwargs):
    """httpx.Client for Databricks workspace or account REST API."""
    import httpx
    auth = DatabricksAuth(profile)
    return httpx.Client(
        auth=auth,
        base_url=auth.host,
        timeout=kwargs.pop("timeout", 30),
        event_hooks=_hooks(kwargs.pop("event_hooks", None)),
        **kwargs,
    )


def gcp_client(scopes: list[str] | None = None, **kwargs):
    """httpx.Client for GCP REST APIs using ADC."""
    import httpx
    return httpx.Client(
        auth=GCPAuth(scopes=scopes),
        timeout=kwargs.pop("timeout", 30),
        event_hooks=_hooks(kwargs.pop("event_hooks", None)),
        **kwargs,
    )

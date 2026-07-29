"""
forgedb.cloudkit.http - Generic HTTP primitives for any REST client.

Public API:
    PaginationProfile, ARM_PAGES, GRAPH_PAGES, DBX_PAGES, GCP_PAGES, OCI_PAGES,
    AWS_PAGES, AWS_MARKER
    get_or_none, list_all, ensure, patch_resource, delete_resource
    poll_until, done_when, ARM_DONE
    ResourcePlan
    my_public_ip, raise_for_body

Compatible with httpx.Client, requests.Session, or any client exposing
.get / .put / .patch / .delete / .post and a response with .status_code,
.json(), .headers, .raise_for_status(), .is_success, .text.
"""
from __future__ import annotations

import copy
import json
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any


# Exact field names whose values should be masked in log output.
# Add new entries here when a new secret field is introduced — do not use
# pattern matching; exact names avoid false positives like "Key" in boto3 tags.
_SECRET_FIELD_NAMES: frozenset[str] = frozenset({
    # ARM / Azure
    "administratorLoginPassword",
    "adminPassword",
    "password",
    "vm_admin_password",
    # AWS boto3
    "MasterUserPassword",
    "MSSQL_SA_PASSWORD",
    # GCP
    "rootPassword",
    # OAuth / generic
    "access_token",
    "client_secret",
    "secret",
    "token",
})


def _mask_secrets(obj: Any) -> Any:
    """Recursively replace values of known secret fields with '***'."""
    if isinstance(obj, dict):
        return {k: ("***" if k in _SECRET_FIELD_NAMES else _mask_secrets(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_secrets(i) for i in obj]
    return obj


def log_create(verb: str, target: str, body: Any = None) -> None:
    """Print a REST create call (verb + URL/method + masked body) before it is made.

    verb   — HTTP verb or boto3 method name, e.g. "POST", "PUT", "rds.create_db_instance"
    target — URL or resource description
    body   — dict/kwargs that will be sent (passwords masked automatically)
    """
    print(f"==> {verb} {target}")
    if body:
        masked = _mask_secrets(copy.deepcopy(body))
        formatted = json.dumps(masked, indent=4, default=str)
        print("    " + formatted.replace("\n", "\n    "))


@dataclass
class PaginationProfile:
    next_key: str = "nextLink"
    page_param: str | None = None
    next_header: str | None = None


ARM_PAGES = PaginationProfile("nextLink")
GRAPH_PAGES = PaginationProfile("@odata.nextLink")
DBX_PAGES = PaginationProfile("next_page_token", page_param="page_token")
GCP_PAGES = PaginationProfile("nextPageToken", page_param="pageToken")
OCI_PAGES = PaginationProfile(next_header="opc-next-page", page_param="page")
AWS_PAGES = PaginationProfile("NextToken", page_param="NextToken")
AWS_MARKER = PaginationProfile("Marker", page_param="Marker")


# ── Error helpers ────────────────────────────────────────────────────────────

def raise_for_body(resp: Any) -> Any:
    """Raise with full body text on HTTP error; return resp on success (chainable)."""
    if resp.is_error:
        raise RuntimeError(
            f"{resp.request.method} {resp.url} -> {resp.status_code}\n{resp.text}"
        )
    return resp


def _fetch(client: Any, url: str, **kwargs) -> dict:
    r = client.get(url, **kwargs)
    r.raise_for_status()
    return r.json()


# ── ARM 202 async dispatch ────────────────────────────────────────────────────

def _arm_poll_async(client: Any, response: Any, label: str, poll_timeout: int = 1200) -> None:
    azure_op = response.headers.get("Azure-AsyncOperation")
    location = response.headers.get("Location")
    interval = int(response.headers.get("Retry-After", 10))

    def _arm_progress(j: dict) -> str:
        return j.get("status", "")

    if azure_op:
        poll_until(lambda: _fetch(client, azure_op), ARM_DONE,
                   interval=interval, timeout=poll_timeout, label=label,
                   progress_fn=_arm_progress)
    elif location:
        def _loc_fetch() -> dict:
            r = client.get(location)
            if r.status_code == 200:
                return {"status": "Succeeded"}
            if r.status_code == 202:
                return {"status": "Pending"}
            r.raise_for_status()
            return {}
        poll_until(_loc_fetch, ARM_DONE, interval=interval, timeout=poll_timeout, label=label,
                   progress_fn=_arm_progress)


_TRANSIENT = (500, 502, 503, 504)


def _get_with_retry(client: Any, url: str, label: str,
                    retry_budget_s: int = 300, **kwargs) -> Any:
    """GET with exponential backoff on transient 5xx errors."""
    start = time.monotonic()
    attempt = 0
    r = client.get(url, **kwargs)
    while r.status_code in _TRANSIENT:
        elapsed = time.monotonic() - start
        remaining = retry_budget_s - elapsed
        if remaining <= 0:
            break
        wait = min(15 * (2 ** attempt), 60)
        wait = min(wait, remaining)
        print(f"    [retry] {r.status_code} on GET {label} - retrying in {wait:.0f}s "
              f"({attempt + 1}, {elapsed:.0f}s/{retry_budget_s}s elapsed)")
        time.sleep(wait)
        r = client.get(url, **kwargs)
        attempt += 1
    return r


def get_or_none(client: Any, url: str, *, retry_budget_s: int = 300, **kwargs) -> dict | None:
    """GET url. Returns JSON body, None on 404, raises on other non-2xx."""
    r = _get_with_retry(client, url, url.split("?")[0].split("/")[-1],
                        retry_budget_s=retry_budget_s, **kwargs)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()


def list_all(
    client: Any,
    url: str,
    key: str = "value",
    paginate: bool = False,
    pagination: PaginationProfile | None = None,
    next_key: str = "nextLink",
    page_param: str | None = None,
    next_header: str | None = None,
    **kwargs,
) -> list[dict]:
    """GET a list endpoint and unwrap items at response[key]. Optionally paginate."""
    if pagination:
        next_key = pagination.next_key or next_key
        page_param = pagination.page_param
        next_header = pagination.next_header

    results: list[dict] = []
    current_url = url
    token: str | None = None

    label = url.split("?")[0].split("/")[-1]
    while True:
        if token and page_param:
            kw = dict(kwargs)
            params = dict(kw.pop("params", None) or {})
            params[page_param] = token
            r = _get_with_retry(client, url, label, params=params, **kw)
        else:
            r = _get_with_retry(client, current_url, label, **kwargs)

        r.raise_for_status()
        body = r.json()
        results.extend(body.get(key, []))

        if not paginate:
            break

        if next_header:
            token = r.headers.get(next_header)
            if not token:
                break
        elif page_param:
            token = body.get(next_key)
            if not token:
                break
        else:
            nxt = body.get(next_key)
            if not nxt:
                break
            current_url = nxt

    return results


def poll_until(
    fetch_fn: Callable[[], Any],
    status_fn: Callable[[Any], bool | str | None],
    interval: int = 10,
    timeout: int = 600,
    label: str = "",
    progress_fn: Callable[[Any], str] | None = None,
    heartbeat_interval: int = 60,
) -> Any:
    """Poll fetch_fn until status_fn returns True (done), str (failure), or None (keep waiting).

    Only prints when the status string changes (transition lines) or every
    heartbeat_interval seconds (to confirm the loop is still alive).  This
    avoids flooding the terminal with identical "RUNNING" lines every 10s.
    """
    start = time.monotonic()
    deadline = start + timeout
    last_state: str | None = None
    last_printed = start

    while time.monotonic() < deadline:
        result = fetch_fn()
        verdict = status_fn(result) if result is not None else None
        if verdict is True:
            return result
        if isinstance(verdict, str):
            raise RuntimeError(f"Operation failed: {verdict}")

        elapsed = int(time.monotonic() - start)
        state = (progress_fn(result) if (progress_fn and result) else "") or ""
        tag = f" [{label}]" if label else ""
        now = time.monotonic()
        state_changed = state != last_state
        heartbeat_due = (now - last_printed) >= heartbeat_interval

        if state_changed or heartbeat_due:
            if state_changed and last_state is not None:
                # Highlight transitions
                print(f"    ... {last_state} → {state}{tag}  ({elapsed}s/{timeout}s elapsed)")
            else:
                print(f"    ... waiting {interval}s {state}{tag}  ({elapsed}s/{timeout}s elapsed)")
            last_state = state
            last_printed = now

        time.sleep(interval)

    raise TimeoutError(
        f"Timed out after {timeout}s [{label}]" if label else f"Timed out after {timeout}s"
    )


def done_when(
    field: str,
    success: str | list[str],
    failure: str | Sequence[str] = (),
    error_msg_fn: Callable[[dict], str] | None = None,
    error_when_fn: Callable[[dict], str | None] | None = None,
) -> Callable[[dict], bool | str | None]:
    """Build a status_fn for poll_until() from dotted field path + terminal values."""
    success_set = {success} if isinstance(success, str) else set(success)
    failure_set = ({failure} if isinstance(failure, str) else set(failure)) if failure else set()
    keys = field.split(".")

    def _get(j: dict) -> str:
        v: Any = j
        for k in keys:
            if not isinstance(v, dict):
                return ""
            v = v.get(k, "")
        return str(v)

    def status_fn(j: dict) -> bool | str | None:
        val = _get(j)
        if val in success_set:
            if error_when_fn:
                err = error_when_fn(j)
                if err:
                    return err
            return True
        if val in failure_set:
            return error_msg_fn(j) if error_msg_fn else f"{field}={val}"
        return None

    return status_fn


ARM_DONE = done_when(
    "status", "Succeeded", ["Failed", "Canceled"],
    error_msg_fn=lambda j: j.get("error", {}).get("message") or j.get("status", "failed"),
)


def my_public_ip() -> str:
    """Return this machine's public IPv4 address (via api.ipify.org)."""
    import urllib.request
    return urllib.request.urlopen("https://api.ipify.org", timeout=5).read().decode().strip()


def collapse_cidrs(cidrs: list[str]) -> list[str]:
    """Collapse a CIDR list: remove subnets covered by wider entries AND merge
    adjacent aligned pairs into supernets (e.g. 34.0.0.0/8 + 35.0.0.0/8 → 34.0.0.0/7).

    Uses ipaddress.collapse_addresses() which handles both cases in one pass.
    strict=False so host bits are tolerated (e.g. "10.1.2.3/8" → 10.0.0.0/8).
    """
    import ipaddress
    nets = [ipaddress.ip_network(c, strict=False) for c in cidrs if c.strip()]
    if not nets:
        return []
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def collapse_cidrs_to_limit(cidrs: list[str], max_rules: int) -> list[str]:
    """Collapse CIDRs and, if still over *max_rules*, iteratively widen the
    narrowest prefix by one bit until the count fits.

    Greedy strategy: at each step, widen the prefix whose supernet adds the
    fewest new IPs (minimising blast-radius growth).  After each widening,
    collapse_addresses() is run again so newly-adjacent pairs merge for free.

    Example: 53 /9 rules + several /32 additions → fits within AWS limit of 60.
    """
    import ipaddress

    nets = list(ipaddress.collapse_addresses(
        ipaddress.ip_network(c, strict=False) for c in cidrs if c.strip()
    ))

    while len(nets) > max_rules:
        best_idx: int | None = None
        best_waste = float("inf")
        for i, net in enumerate(nets):
            if net.prefixlen == 0:
                continue
            supernet = net.supernet(prefixlen_diff=1)
            # Waste = IPs in supernet not yet covered by any net in the list.
            already_covered = sum(
                n.num_addresses for n in nets if n != net and n.subnet_of(supernet)
            )
            waste = supernet.num_addresses - net.num_addresses - already_covered
            if waste < best_waste:
                best_waste = waste
                best_idx = i

        if best_idx is None:
            break

        nets[best_idx] = nets[best_idx].supernet(prefixlen_diff=1)
        nets = list(ipaddress.collapse_addresses(nets))

    return [str(n) for n in nets]


def cidr_is_covered(cidr: str, existing: list[str]) -> bool:
    """Return True if *cidr* is a subnet of (or equal to) any CIDR in *existing*.

    Used to skip adding a narrow rule when a wider covering rule is already present.
    """
    import ipaddress
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    for e in existing:
        try:
            sup = ipaddress.ip_network(e, strict=False)
            if net.subnet_of(sup):
                return True
        except ValueError:
            continue
    return False


def parse_extra_cidrs(additional_cidrs: str, max_rules: int | None = None) -> list[str]:
    """Parse a space- or comma-separated CIDR string into a deduplicated list.

    Merges the explicit argument with the DB_FIREWALL_CIDRS environment variable
    so callers can set standing firewall rules without passing them every time:

        export DB_FIREWALL_CIDRS="34.218.221.56/32 35.94.1.0/24"

    Accepts any mix of spaces and commas as separators.

    Applies collapse_cidrs() (covers subnets removed, adjacent aligned pairs merged,
    e.g. 34.0.0.0/8 + 35.0.0.0/8 → 34.0.0.0/7).

    If *max_rules* is set and the collapsed count still exceeds it, widens prefixes
    one bit at a time (greedy: least-waste first) until the count fits.  Pass
    max_rules=60 for AWS RDS / EC2 security groups.
    """
    import os
    import re
    combined = " ".join(filter(None, [
        os.environ.get("DB_FIREWALL_CIDRS", ""),
        additional_cidrs,
    ]))
    raw = list(dict.fromkeys(
        t for t in re.split(r"[\s,]+", combined.strip()) if t
    ))
    collapsed = collapse_cidrs(raw)
    if max_rules is not None and len(collapsed) > max_rules:
        collapsed = collapse_cidrs_to_limit(collapsed, max_rules)
    return collapsed


def ensure(
    client: Any,
    url: str,
    body: dict | None,
    label: str,
    method: str = "put",
    create_url: str | None = None,
    on_202: Callable[[Any, Any], None] | None = None,
    poll_timeout: int = 1200,
    get_retry_budget_s: int = 300,
    **kwargs,
) -> dict:
    """
    Idempotent create-or-skip. GET url -> 200 skip; GET url -> 404 mutate.

    method="put" (ARM): PUT url with body.
    method="post" (Databricks/GCP): POST create_url (or url) with body.

    on_202 defaults to ARM async polling; pass a different function for other clouds.
    """
    existing = get_or_none(client, url, retry_budget_s=get_retry_budget_s, **kwargs)
    if existing is not None:
        print(f"==> {label} already exists - skipping")
        return existing

    _on_202 = on_202 or (lambda c, r: _arm_poll_async(c, r, label=label, poll_timeout=poll_timeout))
    target = create_url or url
    if body is not None:
        log_create("POST" if method == "post" else "PUT", target, body)
    r = (client.post if method == "post" else client.put)(target, json=body, **kwargs)
    for attempt in range(3):
        if r.status_code not in _TRANSIENT:
            break
        wait = 15 * (attempt + 1)
        print(f"    [retry] {r.status_code} on {method.upper()} {label} - retrying in {wait}s ({attempt+1}/3)")
        time.sleep(wait)
        r = (client.post if method == "post" else client.put)(target, json=body, **kwargs)
        if r.status_code in _TRANSIENT and attempt < 3:
            wait = 15 * (attempt + 1)
            print(f"    [retry] {r.status_code} on {method.upper()} {label} - retrying in {wait}s ({attempt+1}/3)")
            time.sleep(wait)
            continue
        break
    if not r.is_success:
        try:
            print(f"    [ensure] {r.status_code} error body: {r.json()}")
        except Exception:
            print(f"    [ensure] {r.status_code} error body: {r.text[:500]}")
        r.raise_for_status()

    if r.status_code == 202:
        _on_202(client, r)
        return _fetch(client, url, **kwargs)

    print(f"==> Created {label}")
    return r.json() if r.content else {}


def patch_resource(
    client: Any,
    url: str,
    body: dict,
    label: str,
    on_202: Callable[[Any, Any], None] | None = None,
    poll_timeout: int = 1200,
    **kwargs,
) -> dict:
    """PATCH a resource. Does not check existence first."""
    _on_202 = on_202 or (lambda c, r: _arm_poll_async(c, r, label=label, poll_timeout=poll_timeout))
    r = client.patch(url, json=body, **kwargs)
    r.raise_for_status()
    if r.status_code == 202:
        _on_202(client, r)
        return _fetch(client, url, **kwargs)
    print(f"==> Updated {label}")
    return r.json() if r.content else {}


def delete_resource(
    client: Any,
    url: str,
    label: str,
    on_202: Callable[[Any, Any], None] | None = None,
    **kwargs,
) -> None:
    """DELETE a resource with 404 tolerance and 202 async polling."""
    _on_202 = on_202 or (lambda c, r: _arm_poll_async(c, r, label=label))
    log_create("DELETE", url)
    r = client.delete(url, **kwargs)
    if r.status_code == 404:
        print(f"==> {label} already gone - skipping")
        return
    r.raise_for_status()
    if r.status_code == 202:
        _on_202(client, r)
    print(f"==> Deleted {label}")


class ResourcePlan:
    """LIFO teardown tracker.

    apply mode: ensure() creates + registers teardown.
    destroy mode: ensure() only registers teardown; destroy() runs in reverse creation order.
    """

    def __init__(self, *, destroy: bool = False) -> None:
        self._destroy = destroy
        self._stack: list[tuple[str, Callable[[], Any]]] = []

    @property
    def destroying(self) -> bool:
        return self._destroy

    def register(self, label: str, fn: Callable[[], Any]) -> None:
        self._stack.append((label, fn))

    def ensure(
        self,
        client: Any,
        url: str,
        body: dict | None = None,
        *,
        label: str,
        method: str = "put",
        create_url: str | None = None,
        on_202: Callable[[Any, Any], None] | None = None,
        poll_timeout: int = 1200,
        get_retry_budget_s: int = 300,
        **kwargs: Any,
    ) -> dict:
        params = kwargs.get("params")

        def _delete() -> None:
            delete_resource(client, url, label=label, on_202=on_202,
                            **({"params": params} if params else {}))

        self._stack.append((label, _delete))
        if not self._destroy:
            return ensure(client, url, body, label=label, method=method,
                          create_url=create_url, on_202=on_202,
                          poll_timeout=poll_timeout,
                          get_retry_budget_s=get_retry_budget_s, **kwargs)
        return {}

    def destroy(self) -> None:
        n = len(self._stack)
        print(f"\n==> Teardown: {n} resource(s) to remove ...\n")
        for label, fn in reversed(self._stack):
            fn()
        print("\n==> Teardown complete.")

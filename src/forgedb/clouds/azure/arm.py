"""
Azure Resource Manager utilities.

arm_api_version(path_or_type, arm)         -> {"api-version": "<version>"}
refresh_laptop_firewall(arm, rule_url, ...) -> current public IP (string)

api-version cache lives at ~/.cloudkit/api_versions.json - edit to pin a version,
delete an entry to force re-query.
"""
from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path
from typing import Any

from forgedb.cloudkit.http import cidr_is_covered, collapse_cidrs, get_or_none, log_create, my_public_ip, raise_for_body

_CACHE_FILE = Path.home() / ".cloudkit" / "api_versions.json"
_PROVIDER_RE = re.compile(r"/providers/([^/]+)/([^/?]+)", re.IGNORECASE)
_RESOURCES_VER = "2021-04-01"


def arm_api_version(
    path_or_type: str,
    arm: Any,
    prefer_preview: bool = False,
) -> dict[str, str]:
    """Return {"api-version": "<version>"} for an ARM resource type.

    path_or_type may be a full ARM path or a short type
    ("Microsoft.DBforMySQL/flexibleServers"). prefer_preview=True selects the
    newest preview-or-stable; otherwise the newest stable.
    """
    if path_or_type.startswith("/"):
        m = _PROVIDER_RE.search(path_or_type)
        if not m:
            raise ValueError(f"Cannot extract provider from ARM path: {path_or_type}")
        namespace, rtype = m.group(1), m.group(2)
    elif "/" in path_or_type:
        namespace, rtype = path_or_type.split("/", 1)
    else:
        raise ValueError(
            f"Expected 'Namespace/resourceType' or full ARM path, got: {path_or_type}"
        )

    cache_key = f"{namespace}/{rtype}" + ("/preview" if prefer_preview else "")

    cache: dict[str, str] = {}
    if _CACHE_FILE.exists():
        with contextlib.suppress(json.JSONDecodeError, OSError):
            cache = json.loads(_CACHE_FILE.read_text())
    if cache_key in cache:
        return {"api-version": cache[cache_key]}

    r = raise_for_body(
        arm.get(f"/providers/{namespace}", params={"api-version": _RESOURCES_VER})
    )

    versions: list[str] = []
    for rt in r.json().get("resourceTypes", []):
        if rt.get("resourceType", "").lower() == rtype.lower():
            versions = rt.get("apiVersions", [])
            break

    if not versions:
        raise ValueError(f"No API versions found for '{namespace}/{rtype}' - check spelling")

    if prefer_preview:
        chosen = versions[0]
    else:
        stable = [v for v in versions if "preview" not in v.lower()]
        chosen = stable[0] if stable else versions[0]

    cache[cache_key] = chosen
    _CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    _CACHE_FILE.write_text(json.dumps(cache, indent=2))
    suffix = " (preview)" if "preview" in chosen.lower() else ""
    print(f"    [arm_api_version] {namespace}/{rtype} -> {chosen}{suffix}  (cached)")
    return {"api-version": chosen}


def _fw_rule_to_cidr(props: dict) -> str | None:
    """Convert ARM firewall rule properties to a CIDR string, or None if unparseable."""
    import ipaddress
    s, e = props.get("startIpAddress", ""), props.get("endIpAddress", "")
    if not s:
        return None
    try:
        if s == e:
            return f"{s}/32"
        nets = list(ipaddress.summarize_address_range(
            ipaddress.ip_address(s), ipaddress.ip_address(e)
        ))
        return str(nets[0]) if nets else None
    except ValueError:
        return None


def prune_redundant_firewall_rules(
    arm: Any,
    rules_base_url: str,
    covering_cidrs: list[str],
    *,
    managed_urls: set[str],
    params: dict | None = None,
) -> None:
    """DELETE Azure firewall rules that are contained within a wider CIDR in *covering_cidrs*.

    managed_urls: set of rule URLs forgedb itself manages (developer + extra rules) —
    these are never deleted even if they appear redundant.
    """
    kw: dict[str, Any] = {"params": params} if params else {}
    resp = arm.get(rules_base_url, **kw)
    if not resp.is_success:
        return
    for rule in resp.json().get("value", []):
        rule_id: str = rule.get("id", "")
        if any(rule_id.endswith(u.split("/")[-1]) for u in managed_urls):
            continue
        cidr = _fw_rule_to_cidr(rule.get("properties", {}))
        if cidr and cidr_is_covered(cidr, covering_cidrs):
            rule_name = rule.get("name", rule_id)
            log_create("DELETE", rule_id)
            r = arm.delete(rule_id, **kw)
            if r.status_code == 404:
                pass
            elif r.is_success:
                print(f"==> Pruned redundant firewall rule '{rule_name}' ({cidr})"
                      f" — covered by wider CIDR")
            else:
                print(f"    [fw-prune] DELETE {rule_name} -> {r.status_code} (ignored)")


def refresh_laptop_firewall(
    arm: Any,
    rule_url: str,
    *,
    label: str,
    params: dict | None = None,
    extra_cidrs: list[str] | None = None,
) -> str:
    """Ensure the current developer /24 is allowed in an ARM firewall rule.

    Uses /24 so VPN reconnects within the same tunnel subnet never require a
    rule update. Returns the current public IP (not the /24 base).

    Azure SQL Server (Microsoft.Sql/servers) has a batch Replace endpoint that
    sets all rules in one PUT — that path is taken automatically.  MySQL and
    PostgreSQL Flexible Servers offer no equivalent, so they use per-rule PUTs.

    extra_cidrs: additional CIDRs to allow as separate sibling firewall rules.
    After applying all desired rules, unmanaged rules covered by a wider desired
    CIDR are pruned.
    """
    if "/providers/Microsoft.Sql/servers/" in rule_url:
        return _refresh_firewall_sql_batch(arm, rule_url, label=label,
                                           params=params, extra_cidrs=extra_cidrs)
    return _refresh_firewall_per_rule(arm, rule_url, label=label,
                                      params=params, extra_cidrs=extra_cidrs)


def _refresh_firewall_sql_batch(
    arm: Any,
    rule_url: str,
    *,
    label: str,
    params: dict | None = None,
    extra_cidrs: list[str] | None = None,
) -> str:
    """Azure SQL Server batch: GET all rules, merge desired, PUT the full list."""
    import ipaddress

    ip = my_public_ip()
    parts = ip.split(".")
    start_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.0"
    end_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
    kw: dict[str, Any] = {"params": params} if params else {}

    # Extract the managed rule name and the rules collection URL.
    # rule_url = .../firewallRules/{rule_name}
    rules_url, rule_name = rule_url.rsplit("/", 1)
    collapsed_extras = collapse_cidrs(list(extra_cidrs or []))

    # Build the complete set of desired rules keyed by name.
    desired: dict[str, dict[str, Any]] = {
        rule_name: {"name": rule_name, "properties": {
            "startIpAddress": start_ip, "endIpAddress": end_ip,
        }},
    }
    managed_names = {rule_name}
    for i, cidr in enumerate(collapsed_extras):
        net = ipaddress.ip_network(cidr, strict=False)
        name = f"{rule_name}-extra-{i}"
        managed_names.add(name)
        desired[name] = {"name": name, "properties": {
            "startIpAddress": str(net.network_address),
            "endIpAddress": str(net.broadcast_address),
        }}

    dev_cidr = f"{start_ip}/24"
    all_desired_cidrs = collapse_cidrs([dev_cidr] + collapsed_extras)

    # GET the full current rule list.
    resp = arm.get(rules_url, **kw)
    existing_rules: list[dict[str, Any]] = (
        resp.json().get("value", []) if resp.is_success else []
    )

    # Merge: keep unmanaged rules; drop managed names (replaced below);
    # prune narrow unmanaged rules for the same port covered by a wider desired CIDR.
    merged: list[dict[str, Any]] = []
    pruned: list[str] = []
    for rule in existing_rules:
        name: str = rule.get("name", "")
        if name in managed_names:
            continue
        cidr = _fw_rule_to_cidr(rule.get("properties", {}))
        if cidr and cidr_is_covered(cidr, all_desired_cidrs):
            pruned.append(f"'{name}' ({cidr})")
            continue
        merged.append(rule)

    # Determine what changed vs already-correct among desired rules.
    confirmed: list[str] = []
    changes: list[str] = []
    for name, rule in desired.items():
        props = rule["properties"]
        old = next((r for r in existing_rules if r.get("name") == name), None)
        old_props = (old or {}).get("properties", {})
        if (old_props.get("startIpAddress") == props["startIpAddress"]
                and old_props.get("endIpAddress") == props["endIpAddress"]):
            confirmed.append(f"{label} '{name}' (confirmed)")
        else:
            verb = "updated" if old else "created"
            changes.append(f"{label} '{name}' [{verb}]")
        merged.append(rule)

    if not changes and not pruned:
        for msg in confirmed:
            print(f"==> {msg}")
        return ip

    # Single PUT — Replace all firewall rules on the server.
    log_create("PUT", rules_url, {"values": f"[{len(merged)} rules, {len(changes)} changed]"})
    raise_for_body(arm.put(rules_url, json={"values": merged}, **kw))
    for msg in confirmed:
        print(f"==> {msg}")
    for msg in changes:
        print(f"==> {msg}")
    for msg in pruned:
        print(f"==> Pruned redundant firewall rule {msg} — covered by wider CIDR")
    return ip


def _refresh_firewall_per_rule(
    arm: Any,
    rule_url: str,
    *,
    label: str,
    params: dict | None = None,
    extra_cidrs: list[str] | None = None,
) -> str:
    """Per-rule PUT path for Flexible Servers (MySQL/PostgreSQL) — no batch API."""
    import ipaddress

    ip = my_public_ip()
    parts = ip.split(".")
    start_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.0"
    end_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
    kw: dict[str, Any] = {"params": params} if params else {}

    existing = get_or_none(arm, rule_url, **kw)
    props = (existing or {}).get("properties", {})
    if props.get("startIpAddress") == start_ip and props.get("endIpAddress") == end_ip:
        print(f"==> {label} -> {start_ip}/24 (confirmed)")
    else:
        old_start = props.get("startIpAddress", "-")
        _fw_body = {"properties": {"startIpAddress": start_ip, "endIpAddress": end_ip}}
        log_create("PUT", rule_url, _fw_body)
        raise_for_body(arm.put(rule_url, json=_fw_body, **kw))
        print(f"==> {label} -> {start_ip}/24 ({'was ' + old_start if existing else 'created'})")

    collapsed_extras = collapse_cidrs(list(extra_cidrs or []))
    managed_urls: set[str] = {rule_url}
    for i, cidr in enumerate(collapsed_extras):
        net = ipaddress.ip_network(cidr, strict=False)
        s_ip, e_ip = str(net.network_address), str(net.broadcast_address)
        extra_url = f"{rule_url}-extra-{i}"
        managed_urls.add(extra_url)
        ex = get_or_none(arm, extra_url, **kw)
        ex_props = (ex or {}).get("properties", {})
        if ex_props.get("startIpAddress") == s_ip and ex_props.get("endIpAddress") == e_ip:
            print(f"==> {label}-extra-{i} -> {cidr} (confirmed)")
        else:
            _xfw_body = {"properties": {"startIpAddress": s_ip, "endIpAddress": e_ip}}
            log_create("PUT", extra_url, _xfw_body)
            raise_for_body(arm.put(extra_url, json=_xfw_body, **kw))
            print(f"==> {label}-extra-{i} -> {cidr} ({'updated' if ex else 'created'})")

    dev_cidr = f"{start_ip}/24"
    all_desired = collapse_cidrs([dev_cidr] + collapsed_extras)
    rules_base = rule_url.rsplit("/", 1)[0]
    prune_redundant_firewall_rules(arm, rules_base, all_desired,
                                   managed_urls=managed_urls, params=params)
    return ip


def ensure_resource_group(
    arm: Any,
    sub: str,
    rg: str,
    location: str,
    tags: dict[str, str] | None = None,
) -> None:
    """Idempotent create-or-skip for an Azure resource group."""
    rg_url = f"/subscriptions/{sub}/resourceGroups/{rg}"
    existing = get_or_none(arm, rg_url, params={"api-version": _RESOURCES_VER})
    if existing is not None:
        if tags:
            existing_tags: dict[str, str] = existing.get("tags") or {}
            # If the existing RemoveAfter date is later than what we would set,
            # the user manually extended it — preserve their intent and skip.
            existing_remove = existing_tags.get("RemoveAfter", "")
            new_remove = tags.get("RemoveAfter", "")
            if existing_remove and new_remove and existing_remove > new_remove:
                print(f"==> Resource group '{rg}' already exists - skipping "
                      f"(RemoveAfter {existing_remove!r} > {new_remove!r}, user-extended)")
                return
            missing = {k: v for k, v in tags.items() if existing_tags.get(k) != v}
            if missing:
                merged = {**existing_tags, **tags}
                resp = arm.patch(rg_url, json={"tags": merged},
                                 params={"api-version": _RESOURCES_VER})
                raise_for_body(resp)
                print(f"==> Resource group '{rg}' already exists — updated tags")
                return
        print(f"==> Resource group '{rg}' already exists - skipping")
        return
    body: dict[str, Any] = {"location": location}
    if tags:
        body["tags"] = tags
    log_create("PUT", rg_url, body)
    resp = arm.put(rg_url, json=body, params={"api-version": _RESOURCES_VER})
    if resp.status_code == 403:
        # List all subscriptions to help the user pick one they have write access to
        subs_hint = _list_subscriptions_hint(arm, current_sub=sub)
        raise SystemExit(
            f"Cannot create resource group '{rg}' on subscription {sub[:8]}…: permission denied.\n"
            "\n"
            f"Your account needs 'Contributor' or 'Owner' on that subscription.\n"
            f"{subs_hint}\n"
            "Options:\n"
            f"  a) Set azure.subscription_id in ~/.cloudkit/<profile>.json to a subscription\n"
            f"     where you have write access, then re-run.\n"
            f"  b) Ask an admin to create the RG:  az group create -n {rg} -l \"{location}\"\n"
            f"     Then set azure.resource_group in your profile to reuse it.\n"
            "\n"
            "See docs/cloud-resource-limits.md for the full prerequisites checklist."
        )
    raise_for_body(resp)
    print(f"==> Created resource group '{rg}' in {location}")


def _list_subscriptions_hint(arm: Any, current_sub: str) -> str:
    """Return a formatted string listing all enabled subscriptions the user has access to."""
    try:
        resp = arm.get("/subscriptions", params={"api-version": "2020-01-01"})
        if not resp.is_success:
            return ""
        subs = [s for s in resp.json().get("value", []) if s.get("state") == "Enabled"]
        if not subs:
            return ""
        lines = ["\nYour enabled subscriptions:"]
        for s in subs:
            sid = s["subscriptionId"]
            name = s.get("displayName", "")
            marker = " ◀ current (no write access)" if sid == current_sub else ""
            lines.append(f"  {sid[:8]}…  {name}{marker}")
        lines.append("")
        return "\n".join(lines)
    except Exception:
        return ""


def require_azure_cfg(cfg: Any) -> None:
    """Resolve and validate required Azure config fields, auto-detecting where possible.

    Called at the top of every Azure provider's setup/teardown/start/stop.

    Auto-detected when not in profile:
      - azure.subscription_id: from the active az login (isDefault subscription)
      - azure.resource_group:  defaults to '{shared_group_prefix}-rg'
      - azure.location:        from the resource group's location in ARM

    Fails with a clear message if subscription_id or location cannot be resolved.
    """
    from forgedb.core.state import resolve_shared_prefix

    az = getattr(cfg, "azure", None)

    # Auto-detect subscription_id from az login if not set in profile.
    # Pass the target RG name so we can prefer a subscription where the RG already exists.
    if not getattr(az, "subscription_id", ""):
        target_rg = (getattr(az, "resource_group", "")
                     or f"{resolve_shared_prefix(cfg)}-rg")
        sub = _detect_subscription_from_login(rg=target_rg)
        if sub:
            az.subscription_id = sub
            print(f"    [azure] subscription_id not in profile — using active az login: {sub[:8]}…")
        else:
            raise SystemExit(
                "Missing azure.subscription_id and no active az login found.\n"
                "\n"
                "Either set it in your cloudkit profile (~/.cloudkit/<profile>.json):\n"
                '  {"azure": {"subscription_id": "<value>"}}\n'
                "\n"
                "Or log in first: az login\n"
                "\n"
                "See docs/cloud-resource-limits.md for the full prerequisites checklist."
            )

    # Auto-default resource_group to '{shared_prefix}-rg' if not configured
    if not getattr(az, "resource_group", ""):
        az.resource_group = f"{resolve_shared_prefix(cfg)}-rg"
        print(f"    [azure] resource_group not set — defaulting to '{az.resource_group}'")

    # Auto-detect location: try the resource group, then az configure defaults
    if not getattr(az, "location", ""):
        loc = (_detect_location_from_rg(az.subscription_id, az.resource_group)
               or _detect_location_from_az_config())
        if loc:
            az.location = loc
            print(f"    [azure] location not set — detected '{loc}'")
        else:
            raise SystemExit(
                "Missing azure.location and it could not be inferred.\n"
                "\n"
                "Set it in your cloudkit profile (~/.cloudkit/<profile>.json):\n"
                '  {"azure": {"location": "eastus"}}\n'
                "\n"
                "Or set an az CLI default:  az configure --defaults location=eastus\n"
                "\n"
                "See docs/cloud-resource-limits.md for the full prerequisites checklist."
            )


def _detect_subscription_from_login(rg: str | None = None) -> str | None:
    """Return the best subscription ID from az login.

    Uses 'az account show' as the primary source (reflects az account set),
    then checks for an existing RG across all subscriptions as a tiebreaker.

    Preference order:
      1. A subscription where the target resource group already exists
      2. The active subscription from 'az account show'
    """
    import json as _json
    import subprocess

    # Primary: use 'az account show' — this is what az account set updates
    default_sub: str | None = None
    try:
        result = subprocess.run(
            ["az", "account", "show", "--query", "id", "-o", "tsv"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            default_sub = result.stdout.strip() or None
    except Exception:
        pass

    if not rg:
        return default_sub

    # If we have a target RG name, check all subscriptions for an existing match
    all_subs: list[str] = []
    try:
        result = subprocess.run(
            ["az", "account", "list", "--query", "[?state=='Enabled'].id", "-o", "tsv"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            all_subs = [s for s in result.stdout.splitlines() if s.strip()]
    except Exception:
        pass

    # Put default_sub first so it wins if the RG exists there too
    ordered = ([default_sub] if default_sub else []) + [s for s in all_subs if s != default_sub]
    if ordered and rg:
        try:
            from forgedb.cloudkit.auth import arm_client
            with arm_client() as arm:
                for sid in ordered:
                    rg_resp = arm.get(
                        f"/subscriptions/{sid}/resourceGroups/{rg}",
                        params={"api-version": _RESOURCES_VER},
                    )
                    if rg_resp.is_success:
                        return sid
        except Exception:
            pass

    return default_sub


def _detect_location_from_rg(sub: str, rg: str) -> str | None:
    """Return the location of the resource group, or None if it doesn't exist yet."""
    try:
        from forgedb.cloudkit.auth import arm_client
        with arm_client() as arm:
            resp = arm.get(
                f"/subscriptions/{sub}/resourceGroups/{rg}",
                params={"api-version": _RESOURCES_VER},
            )
            if resp.is_success:
                return resp.json().get("location") or None
    except Exception:
        pass
    return None


def _detect_location_from_az_config() -> str | None:
    """Return the default location from ~/.azure/config [defaults] section, or None."""
    import configparser
    az_config = Path.home() / ".azure" / "config"
    if not az_config.exists():
        return None
    try:
        parser = configparser.ConfigParser()
        parser.read(az_config)
        return parser.get("defaults", "location", fallback=None) or None
    except Exception:
        pass
    return None

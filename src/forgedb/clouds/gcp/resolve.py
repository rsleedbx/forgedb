"""
Resolve GCP project/region from state, cfg, or gcloud CLI defaults.

resolve_gcp_cfg(cfg, state=None) -> (project, region)

Discovered values are written back to state (when provided) so subsequent
runs skip the gcloud subprocess.
"""
from __future__ import annotations

import subprocess


def _gcloud(key: str) -> str:
    try:
        out = subprocess.run(
            ["gcloud", "config", "get-value", key],
            capture_output=True, text=True, timeout=5,
        )
        val = out.stdout.strip()
        return "" if val in ("", "(unset)") else val
    except Exception:
        return ""


def resolve_gcp_cfg(cfg: object, state: object | None = None) -> tuple[str, str]:
    """Resolve (project, region). Writes discovered values back to state.

    State wins over cfg so teardown always targets the project that was active
    at provisioning time, not the user's current default.
    """
    saved_project = state.get("infra/gcp_project") if state is not None else ""
    saved_region = state.get("infra/gcp_region") if state is not None else ""

    cfg_project = getattr(cfg.gcp, "project", "") or ""
    cfg_region = getattr(cfg.gcp, "region", "") or ""

    project = saved_project or cfg_project or _gcloud("project")
    region = saved_region or cfg_region or _gcloud("compute/region")

    missing: list[str] = []
    if not project:
        missing.append("gcp.project")
    if not region:
        missing.append("gcp.region")
    if missing:
        raise SystemExit(
            f"GCP setup requires: {', '.join(missing)}.\n"
            "Add them to your cloudkit profile (~/.cloudkit/<profile>.json):\n"
            '  "gcp": {"project": "my-gcp-project", "region": "us-central1"}\n'
            "Or set gcloud defaults: gcloud config set project <PROJECT> && "
            "gcloud config set compute/region <REGION>"
        )

    if state is not None:
        if not saved_project:
            state.put("infra/gcp_project", project)
        if not saved_region:
            state.put("infra/gcp_region", region)

    return project, region

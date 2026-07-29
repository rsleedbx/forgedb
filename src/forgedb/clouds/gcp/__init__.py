"""forgedb.clouds.gcp - GCP Cloud SQL helpers.

Modules:
    resolve.py - project/region resolution from state, cfg, gcloud CLI
    sql.py     - instance lifecycle, operations polling, users, databases
    network.py - authorized networks (firewall)
"""
from __future__ import annotations

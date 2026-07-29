"""forgedb.clouds.aws - AWS RDS / Aurora helpers split by concern.

Modules:
    resolve.py - cfg -> (region, vpc_id, profile) with state + CLI fallbacks
    network.py - DB subnet groups, security groups, firewall (ingress)
    rds.py     - RDS instance lifecycle + parameter groups + version helpers
    aurora.py  - Aurora cluster + cluster parameter groups
"""
from __future__ import annotations

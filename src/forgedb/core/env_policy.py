"""
Unified environment policy across clouds.

env values: "dev" (default) | "staging" | "prod"
  dev      - no backups beyond minimum, no HA, auto-pause where supported
  staging  - backups on, no HA
  prod     - backups on, HA / Multi-AZ on, deletion protection on
"""
from __future__ import annotations

ENVS = frozenset({"dev", "staging", "prod"})


def _check(env: str) -> None:
    if env not in ENVS:
        raise ValueError(f"env must be one of {sorted(ENVS)}, got: {env!r}")


# ── AWS RDS ────────────────────────────────────────────────────────────────────

def aws_env_kwargs(env: str) -> dict:
    """RDS create_db_instance() extras for the given env. Backup >=1 (binlog requirement)."""
    _check(env)
    if env == "prod":
        return {"BackupRetentionPeriod": 7, "MultiAZ": True, "DeletionProtection": True}
    if env == "staging":
        return {"BackupRetentionPeriod": 7, "MultiAZ": False, "DeletionProtection": False}
    return {"BackupRetentionPeriod": 1, "MultiAZ": False, "DeletionProtection": False}


def aws_aurora_cluster_env_kwargs(env: str) -> dict:
    """Aurora cluster extras. HA managed at cluster level so MultiAZ is omitted."""
    _check(env)
    if env == "prod":
        return {"BackupRetentionPeriod": 7, "DeletionProtection": True}
    if env == "staging":
        return {"BackupRetentionPeriod": 7, "DeletionProtection": False}
    return {"BackupRetentionPeriod": 1, "DeletionProtection": False}


# ── Azure ──────────────────────────────────────────────────────────────────────

def azure_flexible_env_props(env: str) -> dict:
    """MySQL/PostgreSQL Flexible Server property extras.

    Caller pops 'storageAutogrow' and merges into the storage sub-dict.
    """
    _check(env)
    retention = {"dev": 1, "staging": 3, "prod": 7}[env]
    autogrow = "Disabled" if env == "dev" else "Enabled"
    return {
        "backup": {"backupRetentionDays": retention, "geoRedundantBackup": "Disabled"},
        "highAvailability": {"mode": "Disabled"},
        "storageAutogrow": autogrow,
    }


def azure_sql_env_db_props(env: str) -> dict:
    """Azure SQL Serverless DB properties; dev = auto-pause after 60 min idle."""
    _check(env)
    return {"autoPauseDelay": 60 if env == "dev" else -1}


# ── GCP Cloud SQL ──────────────────────────────────────────────────────────────

def gcp_backup_cfg(env: str, *, binary_log: bool = False, pitr: bool = False) -> dict:
    """Backup configuration for Cloud SQL settings.backupConfiguration.

    dev     - backups off by default; forced on (1-day retention) when binary_log
              or pitr is set.
    staging - backups on; GCP defaults handle retention.
    prod    - backups on; GCP defaults handle retention.

    binary_log - MySQL only. GCP Cloud SQL requires automated backups to be on
                 whenever binlogging is active. PITR is never enabled here.
    pitr       - PostgreSQL only. Enables pointInTimeRecoveryEnabled, which also
                 requires backups to be on.

    GCP enforces backupRetention >= transactionLogRetention. For dev with
    binary_log or pitr, both are minimised to 1 to keep dev cost low.
    """
    _check(env)
    needs_backup = (env != "dev") or binary_log or pitr
    cfg: dict = {"enabled": needs_backup}

    if binary_log:
        cfg["binaryLogEnabled"] = True
    if pitr:
        cfg["pointInTimeRecoveryEnabled"] = needs_backup

    if needs_backup and env == "dev":
        cfg["transactionLogRetentionDays"] = 1
        cfg["backupRetentionSettings"] = {"retentionUnit": "COUNT", "retainedBackups": 1}

    return cfg


def gcp_deletion_protection(env: str) -> bool:
    _check(env)
    return env == "prod"


def gcp_ssl_mode(env: str) -> str:
    """Cloud SQL settings.ipConfiguration.sslMode."""
    _check(env)
    return "ENCRYPTED_ONLY" if env == "prod" else "ALLOW_UNENCRYPTED_AND_ENCRYPTED"

"""Lightweight TCP connectivity check; shared by every engine configure module."""
from __future__ import annotations

import socket


def tcp_reachable(host: str, port: int, timeout: int = 5) -> bool:
    """Return True if the TCP port is open."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

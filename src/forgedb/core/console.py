from __future__ import annotations


def _ok(msg: str) -> None:
    print(f"  \033[32m✓\033[0m  {msg}", flush=True)


def _warn(msg: str) -> None:
    print(f"  \033[33m⚠\033[0m  {msg}", flush=True)


def _fail(msg: str) -> None:
    print(f"  \033[31m✗\033[0m  {msg}", flush=True)


def _info(msg: str) -> None:
    print(f"     {msg}", flush=True)


def _step(title: str) -> None:
    print(f"\n\033[1m── {title} ──\033[0m", flush=True)

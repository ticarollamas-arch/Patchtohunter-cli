"""Filesystem layout: ~/.opensourcepatchhunter (override with OSPH_HOME)."""
from __future__ import annotations

import os
from pathlib import Path

SUBDIRS = ("projects", "sessions", "checkpoints", "cache", "reports", "workspaces", "logs", "training")


def home() -> Path:
    base = os.environ.get("OSPH_HOME")
    p = Path(base).expanduser() if base else Path.home() / ".opensourcepatchhunter"
    return p


def ensure() -> Path:
    h = home()
    for d in SUBDIRS:
        (h / d).mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(h, 0o700)
    except OSError:
        pass
    return h


def sub(name: str) -> Path:
    p = ensure() / name
    p.mkdir(parents=True, exist_ok=True)
    return p


def db_path() -> Path:
    return ensure() / "osph.sqlite3"


def config_path() -> Path:
    return ensure() / "config.toml"


def secrets_path() -> Path:
    return ensure() / "secrets.toml"

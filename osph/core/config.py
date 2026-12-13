"""Configuration (config.toml) + credentials (secrets.toml, chmod 600, or env vars).

Credentials are never printed, logged or written to reports. Keys may come from
environment variables (comma-separated for several keys) or from secrets.toml.
"""
from __future__ import annotations

import os
import tomllib
from copy import deepcopy
from pathlib import Path

from . import paths
from .util import atomic_write

DEFAULTS: dict = {
    "osph": {
        "researcher": "Ana Caroline Lamas",
        "organization": "CyberHuntLab",
        "language": "pt-BR",
        "offline": False,               # True = never call external AI
        "external_send": "ask",         # ask | allow | deny  (code/evidence to external AI)
        "network_research": "ask",      # ask | allow | deny  (official sites, GitHub/OSV/NVD APIs)
    },
    "keys": {                            # cooperative pause shortcuts
        "pause": ["ctrl+p", "f8"],
        "extra_sequences": [],          # raw escape sequences, e.g. what Fn+P emits (see `osph keys`)
    },
    "limits": {
        "max_file_bytes": 1_000_000,
        "max_files": 200_000,
        "checkpoint_every_files": 50,
        "test_timeout_s": 300,
        "cpu_seconds": 600,
        "memory_mb": 1536,
        "disk_mb": 512,
        "max_procs": 0,                 # 0 = not limited (RLIMIT_NPROC is per-user)
    },
    "sandbox": {
        "network_disabled": True,       # tests run with network off by default
        "backend": "auto",             # auto | unshare | bwrap | none
    },
    "providers": {
        "priority": ["nvidia", "meta", "groq", "gemini", "openrouter", "cerebras", "sambanova", "mistral",
                     "deepseek", "github", "huggingface", "openai", "anthropic", "local"],
        "active": "",                   # empty = first healthy in priority
        "monthly_budget_usd": 0.0,      # 0 = no budget limit (costs are still recorded)
        "max_tokens_per_call": 1800,    # teto de tokens de saída por chamada (controle de custo)
        "prefer_free": False,            # automatic model choice prefers ids marked free (e.g. ':free')
    },
    "web": {"host": "127.0.0.1", "port": 8765},
}


def _merge(base: dict, over: dict) -> dict:
    out = deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def _toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    s = str(v).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def to_toml(data: dict, prefix: str = "") -> str:
    lines: list[str] = []
    scalars = {k: v for k, v in data.items() if not isinstance(v, dict)}
    tables = {k: v for k, v in data.items() if isinstance(v, dict)}
    if prefix and scalars:
        lines.append(f"[{prefix}]")
    for k, v in scalars.items():
        lines.append(f"{_q(k)} = {_toml_value(v)}")
    if scalars:
        lines.append("")
    for k, v in tables.items():
        lines.append(to_toml(v, f"{prefix}.{_q(k)}" if prefix else _q(k)))
    return "\n".join(lines)


def _q(key: str) -> str:
    return key if key.replace("_", "").replace("-", "").isalnum() else f'"{key}"'


class Config:
    def __init__(self, path: Path | None = None, secrets: Path | None = None):
        self.path = Path(path) if path else paths.config_path()
        self.secrets_path = Path(secrets) if secrets else paths.secrets_path()
        self.data = deepcopy(DEFAULTS)
        self._secrets: dict = {}
        self.load()

    # ---------------------------------------------------------------- load/save
    def load(self) -> None:
        if self.path.is_file():
            with open(self.path, "rb") as f:
                self.data = _merge(DEFAULTS, tomllib.load(f))
        if self.secrets_path.is_file():
            with open(self.secrets_path, "rb") as f:
                self._secrets = tomllib.load(f)

    def save(self) -> None:
        atomic_write(self.path, to_toml(self.data))

    def save_secrets(self) -> None:
        atomic_write(self.secrets_path, to_toml(self._secrets), mode=0o600)

    # ---------------------------------------------------------------- access
    def get(self, dotted: str, default=None):
        cur = self.data
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur

    def set(self, dotted: str, value) -> None:
        parts = dotted.split(".")
        cur = self.data
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = value

    # ---------------------------------------------------------------- providers
    def provider_cfg(self, name: str) -> dict:
        return self.data.setdefault("providers", {}).setdefault(name, {})

    def keys_for(self, name: str, env_var: str | None, env_aliases=()) -> list[str]:
        keys: list[str] = []
        for var in (env_var, *env_aliases):
            if var and os.environ.get(var):
                keys += [k.strip() for k in os.environ[var].split(",") if k.strip()]
        keys += [k for k in self._secrets.get(name, {}).get("keys", []) if k]
        seen, out = set(), []
        for k in keys:
            if k not in seen:
                seen.add(k)
                out.append(k)
        return out

    def add_key(self, name: str, key: str) -> None:
        entry = self._secrets.setdefault(name, {})
        lst = entry.setdefault("keys", [])
        if key not in lst:
            lst.append(key)
        self.save_secrets()

    def remove_keys(self, name: str) -> int:
        n = len(self._secrets.get(name, {}).get("keys", []))
        self._secrets.pop(name, None)
        self.save_secrets()
        return n

    def secret(self, name: str, field: str = "token") -> str:
        env = {"github": "GITHUB_TOKEN"}.get(name)
        if env and os.environ.get(env):
            return os.environ[env]
        return str(self._secrets.get(name, {}).get(field, ""))

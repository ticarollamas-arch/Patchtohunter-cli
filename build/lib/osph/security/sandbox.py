"""Sandboxed command runner for local tests.

Isolation actually applied (reported in every result, never assumed):
* network namespace via `unshare -rn` or `bwrap --unshare-net` when available;
* new process group (lets the task pause it with SIGSTOP / resume with SIGCONT);
* rlimits: CPU seconds, max file size (disk), address space (where safe), processes;
* minimal environment (no API keys / tokens inherited), wall-clock timeout;
* runs inside an isolated working copy — originals are never touched.
This is NOT a VM. Unknown code from untrusted sources should still be run in a
disposable VM/container; OSPH says so in reports.
"""
from __future__ import annotations

import os
import resource
import shutil
import subprocess
import time
from functools import lru_cache
from pathlib import Path

from .redact import redact

PASS_ENV = ("LANG", "LC_ALL", "TERM", "GOPATH", "GOMODCACHE", "GOROOT", "CARGO_HOME", "RUSTUP_HOME",
            "JAVA_HOME", "NODE_PATH", "VIRTUAL_ENV", "PYTHONPATH", "GOFLAGS")
VA_HUNGRY = ("go", "node", "npm", "npx", "java", "mvn", "gradle", "cargo", "dotnet", "deno", "bun")


@lru_cache(maxsize=1)
def detect_backend() -> str:
    if shutil.which("unshare"):
        try:
            r = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=5)
            if r.returncode == 0:
                return "unshare"
        except Exception:  # noqa: BLE001
            pass
    if shutil.which("bwrap"):
        try:
            r = subprocess.run(["bwrap", "--dev-bind", "/", "/", "--unshare-net", "true"],
                               capture_output=True, timeout=5)
            if r.returncode == 0:
                return "bwrap"
        except Exception:  # noqa: BLE001
            pass
    return "none"


def _limits(cpu_s: int, mem_mb: int, disk_mb: int, nproc: int, va_ok: bool):
    def apply():
        os.setsid()
        try:
            if cpu_s:
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 5))
            if disk_mb:
                b = disk_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_FSIZE, (b, b))
            if mem_mb and va_ok:
                b = mem_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (b, b))
            if nproc:
                resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
        except (ValueError, OSError):
            pass
    return apply


def run(cmd: list[str], cwd: Path, *, timeout: int = 300, network: bool = False,
        control=None, limits: dict | None = None, backend: str = "auto",
        extra_env: dict | None = None, max_output: int = 20000) -> dict:
    limits = limits or {}
    cwd = Path(cwd)
    home = cwd / ".osph-home"
    home.mkdir(exist_ok=True)
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": str(home),
           "PYTHONDONTWRITEBYTECODE": "1", "CI": "1", "OSPH_SANDBOX": "1"}
    for k in PASS_ENV:
        if k in os.environ:
            env[k] = os.environ[k]
    if not network:
        env["GOPROXY"] = "off"
        env["GOFLAGS"] = (env.get("GOFLAGS", "") + " -mod=mod").strip()
        env["npm_config_offline"] = "true"
    if "GOCACHE" not in env:
        env["GOCACHE"] = os.environ.get("GOCACHE") or str(Path.home() / ".cache" / "go-build")
    env.update(extra_env or {})

    chosen = detect_backend() if backend == "auto" else backend
    wrapped = list(cmd)
    isolated = False
    if not network:
        if chosen == "unshare":
            wrapped = ["unshare", "-rn", "--"] + wrapped
            isolated = True
        elif chosen == "bwrap":
            wrapped = ["bwrap", "--dev-bind", "/", "/", "--unshare-net", "--chdir", str(cwd), "--"] + wrapped
            isolated = True
    va_ok = Path(cmd[0]).name not in VA_HUNGRY
    nproc = int(limits.get("max_procs", 0) or 0)
    t0 = time.time()
    result = {"cmd": cmd, "cwd": str(cwd), "network_requested": network,
              "network_isolated": isolated if not network else False, "sandbox_backend": chosen,
              "limits": {"cpu_s": limits.get("cpu_seconds"), "memory_mb": limits.get("memory_mb") if va_ok
                         else "não aplicado (runtime precisa de espaço de endereço amplo)",
                         "disk_mb": limits.get("disk_mb"), "max_procs": nproc or "não aplicado"},
              "timed_out": False}
    try:
        proc = subprocess.Popen(wrapped, cwd=str(cwd), env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, errors="replace",
                                preexec_fn=_limits(int(limits.get("cpu_seconds", 600) or 0),
                                                   int(limits.get("memory_mb", 0) or 0),
                                                   int(limits.get("disk_mb", 0) or 0), nproc, va_ok))
    except FileNotFoundError as e:
        result.update(exit_code=None, stdout="", stderr=f"NOT RUN: comando não encontrado ({e})",
                      duration_s=0.0)
        return result
    if control is not None:
        control.register_proc(proc)
    try:
        deadline = t0 + timeout
        out = err = ""
        while True:
            try:
                out, err = proc.communicate(timeout=1.0)
                break
            except subprocess.TimeoutExpired:
                # time spent suspended by a cooperative pause does not count
                if control is not None and proc.pid in getattr(control, "suspended", []):
                    deadline += 1.0
                if time.time() > deadline:
                    result["timed_out"] = True
                    try:
                        os.killpg(os.getpgid(proc.pid), 9)
                    except OSError:
                        pass
                    out, err = proc.communicate()
                    break
    finally:
        if control is not None:
            control.unregister_proc(proc)
    result.update(exit_code=None if result["timed_out"] else proc.returncode,
                  stdout=redact(out[-max_output:]), stderr=redact(err[-max_output:]),
                  duration_s=round(time.time() - t0, 2))
    if result["timed_out"]:
        result["stderr"] += "\nTIMEOUT"
    return result

"""Run tests in the sandbox and parse per-test outcomes (unittest, pytest, go test,
cargo, node --test). Results are what actually happened — never synthesized."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

from ..security import sandbox

UNITTEST = re.compile(r"^(test\w+) \(([\w.]+)\)(?:\s*\n?.*?)? \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
PYTEST = re.compile(r"^(PASSED|FAILED|ERROR) ([\w/.\-]+)::(?:(\w+)::)?(\w+)", re.M)
GOTEST = re.compile(r"^\s*--- (PASS|FAIL|SKIP): (\w+)", re.M)
CARGO = re.compile(r"^test ([\w:]+) \.\.\. (ok|FAILED|ignored)", re.M)


def parse_results(output: str) -> dict:
    res: dict[str, str] = {}
    for name, _cls, st in UNITTEST.findall(output):
        res[name] = "pass" if st == "ok" else ("skip" if st.startswith("skipped") else "fail")
    for st, _f, _cls, name in PYTEST.findall(output):
        res[name] = "pass" if st == "PASSED" else "fail"
    for st, name in GOTEST.findall(output):
        res[name] = {"PASS": "pass", "FAIL": "fail"}.get(st, "skip")
    for name, st in CARGO.findall(output):
        res[name.split("::")[-1]] = "pass" if st == "ok" else ("skip" if st == "ignored" else "fail")
    return res


def run_tests(cmd: list[str], cwd: Path, cfg=None, control=None, timeout: int | None = None) -> dict:
    limits = dict(cfg.get("limits", {})) if cfg else {}
    net_off = bool(cfg.get("sandbox.network_disabled", True)) if cfg else True
    backend = cfg.get("sandbox.backend", "auto") if cfg else "auto"
    if cmd and cmd[0] == "python3" and not shutil.which("python3"):
        import sys
        cmd = [sys.executable] + cmd[1:]
    r = sandbox.run(cmd, cwd, timeout=timeout or int(limits.get("test_timeout_s", 300)), network=not net_off,
                    control=control, limits=limits, backend=backend)
    r["tests"] = parse_results((r.get("stdout") or "") + "\n" + (r.get("stderr") or ""))
    r["status"] = ("NOT RUN" if r.get("exit_code") is None and not r.get("timed_out")
                   else "TIMEOUT" if r.get("timed_out") else "PASS" if r["exit_code"] == 0 else "FAIL")
    return r


def suite_command(project: dict, finding_file: str, ws: Path) -> list[str] | None:
    langs = project.get("languages") or {}
    pkg = str(Path(finding_file).parent) if finding_file else "."
    if (ws / "go.mod").exists():
        return ["go", "test", "-count=1", f"./{pkg}" if pkg != "." else "./..."]
    if (ws / "Cargo.toml").exists():
        return ["cargo", "test", "--offline", "-q"]
    if "pytest" in (project.get("test_frameworks") or []) and shutil.which("pytest"):
        return ["python3", "-m", "pytest", "-q", pkg]
    if langs.get("Python") or finding_file.endswith(".py"):
        return ["python3", "-m", "unittest", "discover", "-s", pkg, "-v"]
    if (ws / "package.json").exists() and "npm test" in (project.get("test_frameworks") or []):
        return ["npm", "test", "--silent"]
    return None

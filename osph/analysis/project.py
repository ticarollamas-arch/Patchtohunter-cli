"""Project identification (architecture agent backend): repository, organization,
branch, commit, version, build systems, languages, components, tests, entry points."""
from __future__ import annotations

import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path

from .languages import BUILD_MARKERS, CODE_LANGS, HUGE_PROJECTS, detect_language

IGNORE_DIRS = {".git", "node_modules", "vendor", "third_party", "__pycache__", ".venv", "venv", "dist",
               "build", "target", "out", ".idea", ".tox", ".mypy_cache", ".gradle", "bazel-out", ".osph-home"}


def git(root: Path, *args, timeout=15) -> str:
    try:
        r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def parse_remote(url: str) -> tuple[str, str]:
    m = re.search(r"github\.com[:/]+([^/]+)/([^/.\s]+?)(?:\.git)?/?$", url or "")
    return (m.group(1), m.group(2)) if m else ("", "")


def manifest_info(root: Path) -> dict:
    info: dict = {}
    gm = root / "go.mod"
    if gm.is_file():
        m = re.search(r"^module\s+(\S+)", gm.read_text(errors="ignore"), re.M)
        if m:
            info["module"] = m.group(1)
    pj = root / "package.json"
    if pj.is_file():
        try:
            d = json.loads(pj.read_text(errors="ignore"))
            info["module"] = info.get("module") or d.get("name", "")
            info["version"] = d.get("version", "")
            info["test_script"] = (d.get("scripts") or {}).get("test", "")
        except ValueError:
            pass
    for name in ("pyproject.toml", "Cargo.toml"):
        f = root / name
        if f.is_file():
            t = f.read_text(errors="ignore")
            m = re.search(r'^\s*name\s*=\s*"([^"]+)"', t, re.M)
            v = re.search(r'^\s*version\s*=\s*"([^"]+)"', t, re.M)
            if m:
                info["module"] = info.get("module") or m.group(1)
            if v:
                info["version"] = info.get("version") or v.group(1)
    return info


def quick_survey(root: Path, max_files: int = 400_000) -> dict:
    """Counts only (no file contents in memory)."""
    langs: Counter = Counter()
    comps: Counter = Counter()
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        rel = Path(dirpath).relative_to(root)
        top = rel.parts[0] if rel.parts else "."
        for name in filenames:
            lang = detect_language(Path(name))
            if lang != "Other":
                langs[lang] += 1
                if lang in CODE_LANGS:
                    comps[top] += 1
            n += 1
            if n >= max_files:
                return {"languages": dict(langs), "components": comps.most_common(15), "files": n,
                        "truncated": True}
    return {"languages": dict(langs), "components": comps.most_common(15), "files": n, "truncated": False}


def identify(root: Path) -> dict:
    root = Path(root).resolve()
    if root.is_file():
        return {"root": str(root), "name": root.name, "kind": "file", "languages": {detect_language(root): 1}}
    remote = git(root, "config", "--get", "remote.origin.url")
    org, repo = parse_remote(remote)
    sha = git(root, "rev-parse", "HEAD")
    branch = git(root, "rev-parse", "--abbrev-ref", "HEAD")
    describe = git(root, "describe", "--tags", "--always")
    builds = {m: d for m, d in BUILD_MARKERS.items() if (root / m).exists()}
    man = manifest_info(root)
    survey = quick_survey(root)
    huge = [name for name, markers in HUGE_PROJECTS.items() if all((root / m).exists() for m in markers)]
    if man.get("module") == "k8s.io/kubernetes" and "kubernetes" not in huge:
        huge.append("kubernetes")
    code_langs = {k: v for k, v in survey["languages"].items() if k in CODE_LANGS}
    tests = []
    if (root / "go.mod").exists():
        tests.append("go test")
    if (root / "Cargo.toml").exists():
        tests.append("cargo test")
    if man.get("test_script"):
        tests.append("npm test")
    pyproject = (root / "pyproject.toml").read_text(errors="ignore") if (root / "pyproject.toml").exists() else ""
    if (root / "pytest.ini").exists() or (root / "conftest.py").exists() or "pytest" in pyproject:
        tests.append("pytest")
    if code_langs.get("Python") and "pytest" not in tests:
        tests.append("python -m unittest")
    if (root / "pom.xml").exists():
        tests.append("mvn test")
    if (root / "build.gradle").exists() or (root / "build.gradle.kts").exists():
        tests.append("gradle test")
    if (root / "CMakeLists.txt").exists():
        tests.append("ctest")
    if (root / "Gemfile").exists():
        tests.append("rspec / rake test")
    if (root / "composer.json").exists():
        tests.append("phpunit")
    return {
        "root": str(root), "name": repo or man.get("module", "").split("/")[-1] or root.name,
        "kind": "git" if sha else "directory", "remote": remote, "organization": org, "repository": repo,
        "branch": branch or "NOT AVAILABLE (não é um repositório git)",
        "commit_sha": sha or "NOT AVAILABLE (não é um repositório git)",
        "version": man.get("version") or describe or "NOT AVAILABLE",
        "module": man.get("module", ""), "build_systems": builds, "languages": code_langs,
        "all_languages": survey["languages"], "components": survey["components"], "file_count": survey["files"],
        "test_frameworks": tests, "huge_project": huge,
        "dirty": bool(git(root, "status", "--porcelain")) if sha else None,
    }

"""Isolated working copies. The original project is never modified; its touched
files are hashed before and after so the protection can be proven."""
from __future__ import annotations

import difflib
import shutil
import subprocess
from pathlib import Path

from ..core import paths
from ..core.util import new_id, sha256_file

COPY_IGNORE = shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".venv", "venv", "target",
                                     "bazel-*", ".tox", ".mypy_cache", ".pytest_cache", ".osph-home")


def create(root: Path, label: str = "") -> dict:
    root = Path(root).resolve()
    ws = paths.sub("workspaces") / f"{label or root.name}-{new_id()}"
    method = "copytree"
    is_git = (root / ".git").exists()
    clean = False
    if is_git:
        r = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True,
                           timeout=60)
        clean = r.returncode == 0 and not r.stdout.strip()
    if is_git and clean:
        r = subprocess.run(["git", "clone", "-q", "--shared", "--no-hardlinks", str(root), str(ws)],
                           capture_output=True, text=True, timeout=600)
        if r.returncode == 0:
            method = "git clone --shared (commit idêntico ao original)"
        else:
            shutil.rmtree(ws, ignore_errors=True)
    if method == "copytree":
        shutil.copytree(root, ws, ignore=COPY_IGNORE, symlinks=True)
    return {"path": str(ws), "method": method, "original": str(root)}


def snapshot(root: Path, rel_files: list[str]) -> dict:
    out = {}
    for rel in rel_files:
        p = Path(root) / rel
        out[rel] = sha256_file(p) if p.is_file() else None
    return out


def unified_diff(original_root: Path, ws: Path, rel_files: list[str], new_files: list[str] | None = None) -> str:
    chunks = []
    for rel in rel_files:
        a = (Path(original_root) / rel).read_text(errors="ignore").splitlines(keepends=True)
        b = (Path(ws) / rel).read_text(errors="ignore").splitlines(keepends=True)
        if a != b:
            chunks.append("".join(difflib.unified_diff(a, b, f"a/{rel}", f"b/{rel}")))
    for rel in new_files or []:
        b = (Path(ws) / rel).read_text(errors="ignore").splitlines(keepends=True)
        chunks.append("".join(difflib.unified_diff([], b, "/dev/null", f"b/{rel}")))
    return "".join(c if c.endswith("\n") else c + "\n" for c in chunks)


def apply_patch(ws: Path, patch_file: Path) -> dict:
    attempts = [
        (["git", "apply", "--check", "--whitespace=nowarn", str(patch_file)],
         ["git", "apply", "--whitespace=nowarn", str(patch_file)]),
        (["patch", "--dry-run", "-p1", "-i", str(patch_file)], ["patch", "-p1", "-i", str(patch_file)]),
    ]
    last_err = "nenhuma ferramenta de patch disponível (git/patch)"
    for check, cmd in attempts:
        try:
            r = subprocess.run(check, cwd=ws, capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            continue
        if r.returncode == 0:
            r2 = subprocess.run(cmd, cwd=ws, capture_output=True, text=True, timeout=60)
            return {"applied": r2.returncode == 0, "tool": cmd[0], "stderr": r2.stderr[-2000:]}
        last_err = (r.stderr or r.stdout)[-2000:]
    return {"applied": False, "tool": None, "stderr": last_err}


def changed_files_from_patch(text: str) -> list[str]:
    files = []
    for line in text.splitlines():
        if line.startswith("+++ "):
            p = line[4:].strip().split("\t")[0]
            if p != "/dev/null":
                files.append(p[2:] if p.startswith("b/") else p)
    return files

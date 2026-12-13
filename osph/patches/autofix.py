"""Deterministic minimal fixes for well-understood patterns. Each fix is a
CANDIDATE: it only becomes PATCH_VALIDATED after BEFORE=FAIL / AFTER=PASS."""
from __future__ import annotations

import ast
import re
from pathlib import Path


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _ensure_import(src: str, stmt: str, name: str) -> str:
    if re.search(rf"^\s*(from pathlib import .*\b{name}\b|import {name}\b)", src, re.M):
        return src
    lines = src.splitlines(keepends=True)
    idx = 0
    in_doc = False
    for i, l in enumerate(lines):
        s = l.strip()
        if i == 0 and s.startswith(('"""', "'''")):
            in_doc = not (s.count('"""') >= 2 or s.count("'''") >= 2)
            idx = i + 1
            continue
        if in_doc:
            if '"""' in s or "'''" in s:
                in_doc = False
            idx = i + 1
            continue
        if s.startswith(("import ", "from ")) or s.startswith("#") or not s:
            idx = i + 1 if s.startswith(("import ", "from ")) else idx
            continue
        break
    lines.insert(idx, stmt + "\n")
    return "".join(lines)


def fix_python_path_traversal(src: str, finding) -> tuple[str, str] | None:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    flow_lines = [s["line"] for s in finding.flow or []]
    target = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and node.lineno in flow_lines and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            v = node.value
            if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Div):
                target = ("div", node, v.left, v.right)
            elif isinstance(v, ast.Call) and ast.unparse(v.func) in ("os.path.join", "path.join") and len(v.args) >= 2:
                target = ("join", node, v.args[0], v.args[1:])
    if not target:
        return None
    kind, node, base, rest = target
    lines = src.splitlines(keepends=True)
    if node.end_lineno != node.lineno:
        return None
    line = lines[node.lineno - 1]
    ind = _indent(line)
    var = node.targets[0].id
    base_src = ast.unparse(base)
    if kind == "div":
        if base_src.startswith("Path(") or base_src.startswith("pathlib.Path("):
            base_expr = base_src
        else:
            base_expr = f"Path({base_src})"
        user_src = ast.unparse(rest)
        new = (f"{ind}_osph_base = {base_expr}.resolve()\n"
               f"{ind}{var} = (_osph_base / {user_src}).resolve()\n"
               f"{ind}if _osph_base != {var} and _osph_base not in {var}.parents:\n"
               f"{ind}    raise ValueError(\"path traversal blocked: path escapes base directory\")\n")
        lines[node.lineno - 1] = new
        out = "".join(lines)
        out = _ensure_import(out, "from pathlib import Path", "Path")
    else:
        parts = ", ".join(ast.unparse(a) for a in rest)
        new = (f"{ind}_osph_base = os.path.realpath({base_src})\n"
               f"{ind}{var} = os.path.realpath(os.path.join(_osph_base, {parts}))\n"
               f"{ind}if os.path.commonpath([_osph_base, {var}]) != _osph_base:\n"
               f"{ind}    raise ValueError(\"path traversal blocked: path escapes base directory\")\n")
        lines[node.lineno - 1] = new
        out = "".join(lines)
        out = _ensure_import(out, "import os", "os")
    return out, ("Confinamento do caminho: resolve o caminho final (inclusive symlinks) e rejeita qualquer "
                 "resultado fora do diretório base.")


def fix_line_rewrite(src: str, finding) -> tuple[str, str] | None:
    lines = src.splitlines(keepends=True)
    i = finding.line - 1
    if not (0 <= i < len(lines)):
        return None
    line = lines[i]
    if finding.rule_id == "py.yaml" and "Loader" not in line:
        new = re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", line, count=1)
        why = "yaml.load → yaml.safe_load (não constrói objetos Python arbitrários)."
    elif finding.rule_id == "py.tls" and "verify=False" in line.replace(" ", ""):
        new = re.sub(r"verify\s*=\s*False", "verify=True", line)
        why = "Reativa a verificação do certificado TLS."
    elif finding.rule_id == "go.perm":
        new = re.sub(r"0o?777", "0o750", re.sub(r"0o?666", "0o640", line))
        why = "Reduz permissões amplas (0777/0666) para 0750/0640."
    else:
        return None
    if new == line:
        return None
    lines[i] = new
    return "".join(lines), why


def propose(finding, root: Path) -> dict | None:
    """Returns {"file", "new_source", "rationale"} or None if no deterministic fix exists."""
    p = Path(root) / finding.file
    if not p.is_file():
        return None
    src = p.read_text(errors="ignore")
    res = None
    if finding.language == "Python" and finding.category == "path-traversal":
        res = fix_python_path_traversal(src, finding)
    if res is None:
        res = fix_line_rewrite(src, finding)
    if res is None:
        return None
    new, why = res
    return {"file": finding.file, "new_source": new, "rationale": why, "method": "autofix determinístico"}

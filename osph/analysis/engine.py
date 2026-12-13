"""Incremental, resumable static analysis engine.

* Streams files one by one (never loads a whole repository in memory).
* Stable ordering (sorted walk) so a checkpoint cursor can resume exactly.
* SQLite file index: unchanged files (size+mtime+sha256) reuse previous results.
* Calls task.control.safe_point() after every file → cooperative pause/stop.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Iterator

from ..core.util import now_iso, sha256_bytes
from ..evidence.model import EvidenceRecord, Finding
from ..security.redact import redact
from .languages import CODE_LANGS, CONFIG_LANGS, detect_language, is_test_file
from .project import IGNORE_DIRS
from .pyflow import analyze_python
from .rules import AREAS, rules_for
from ..method import classify_path, extract_context, flow_intrafile, hotspot_score, promise_findings

MAX_STORED_FINDINGS = 3000
# bump when rules/analyzers change so cached per-file results are recomputed
ANALYZER_VERSION = "2.3.0"


def iter_files(root: Path, subpath: str = "") -> Iterator[Path]:
    """Áreas quentes primeiro (fronteira de confiança), ordem estável p/ checkpoint."""
    base = (root / subpath) if subpath else root
    if base.is_file():
        yield base
        return
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.startswith(".osph"))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            lang = detect_language(p)
            if lang in CODE_LANGS or lang in CONFIG_LANGS:
                found.append(p)
    def key(p: Path):
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            rel = p.name
        return (-hotspot_score(rel)[0], rel)
    yield from sorted(found, key=key)


# ---------------------------------------------------------------- custom multi-line checks
_STAT = re.compile(r"\bos\.(Stat|Lstat)\(\s*([\w.]+)")
_USE = r"\bos\.(Open|OpenFile|Remove|RemoveAll|Chmod|Chown|Rename|ReadFile|WriteFile|Create|Symlink|Readlink)\(\s*{var}\b"
_PYEXISTS = re.compile(r"os\.path\.(exists|isfile|isdir)\(\s*([\w.]+)\s*\)")


def toctou_checks(lang: str, lines: list[str]) -> list[dict]:
    out = []
    if lang == "Go":
        for i, line in enumerate(lines):
            m = _STAT.search(line)
            if not m:
                continue
            var = re.escape(m.group(2))
            use = re.compile(_USE.format(var=var))
            for j in range(i, min(i + 25, len(lines))):
                if use.search(lines[j][m.end():] if j == i else lines[j]):
                    out.append({"line": i + 1, "use_line": j + 1, "var": m.group(2)})
                    break
    elif lang == "Python":
        for i, line in enumerate(lines):
            m = _PYEXISTS.search(line)
            if not m:
                continue
            var = re.escape(m.group(2))
            use = re.compile(rf"(open|os\.remove|os\.unlink|shutil\.\w+|os\.chmod|os\.rename)\(\s*{var}\b")
            for j in range(i + 1, min(i + 15, len(lines))):
                if use.search(lines[j]):
                    out.append({"line": i + 1, "use_line": j + 1, "var": m.group(2)})
                    break
    return out


SYMBOL_RX = {
    "Go": re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)"),
    "Rust": re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)"),
    "C": re.compile(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;]*\)\s*\{?\s*$"),
    "C++": re.compile(r"^[A-Za-z_][\w:\s\*&<>]*?\b([\w:~]+)\s*\([^;]*\)\s*(const)?\s*\{?\s*$"),
    "Java": re.compile(r"^\s*(?:public|private|protected|static|final|\s)+[\w<>\[\], ]+\s+(\w+)\s*\("),
    "Kotlin": re.compile(r"^\s*(?:\w+\s+)*fun\s+(?:<[^>]+>\s*)?([\w.]+)\s*\("),
    "C#": re.compile(r"^\s*(?:public|private|protected|internal|static|async|override|virtual|\s)+[\w<>\[\], ]+\s+(\w+)\s*\("),
    "JavaScript": re.compile(r"(?:function\s+(\w+)|(\w+)\s*[:=]\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>))"),
    "TypeScript": re.compile(r"(?:function\s+(\w+)|(\w+)\s*[:=]\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>))"),
    "Swift": re.compile(r"^\s*(?:\w+\s+)*func\s+(\w+)"),
    "Ruby": re.compile(r"^\s*def\s+([\w.?!]+)"),
    "PHP": re.compile(r"function\s+(\w+)\s*\("),
}


def enclosing_symbol(lang: str, lines: list[str], line_no: int) -> str:
    rx = SYMBOL_RX.get(lang)
    if lang == "Python":
        rx = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)")
    if not rx:
        return ""
    for i in range(line_no - 1, max(-1, line_no - 400), -1):
        m = rx.search(lines[i])
        if m:
            return next((g for g in m.groups() if g), "")
    return ""


def doc_lines(text: str) -> set[int]:
    """Line numbers that are docstrings / bare string literals (never executed as code)."""
    import ast
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set()
    out: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(getattr(node, "value", None), ast.Constant) \
                and isinstance(node.value.value, str):
            out.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return out


# ---------------------------------------------------------------- per file
def analyze_file(path: Path, rel: str, text: str, lang: str) -> tuple[list[dict], list[dict]]:
    """Returns (finding dicts, symbols). Pure function → cacheable in the file index."""
    lines = text.splitlines()
    found: list[dict] = []
    symbols: list[dict] = []
    test_file = is_test_file(rel)
    flow_lines: set[tuple[int, str]] = set()

    if lang == "Python":
        flows, symbols, err = analyze_python(text)
        if test_file:
            flows = []          # test code exercises APIs on purpose; flows there are noise
        for fl in flows:
            flow_lines.add((fl["line"], fl["cwe"]))
            for st in fl["flow"]:
                st["file"] = rel
            found.append({
                "title": fl["title"], "category": fl["category"], "cwe": fl["cwe"], "file": rel,
                "line": fl["line"], "snippet": lines[fl["line"] - 1].strip()[:240], "language": lang,
                "rule_id": "py.flow", "security_area": fl["area"], "function": fl["function"],
                "confidence": "high" if fl["strong_source"] else "low", "flow": fl["flow"],
                "state": "STATIC_SUPPORTED" if fl["strong_source"] else "HYPOTHESIS",
                "potential_impact": f"Fonte: {fl['source']}. Fluxo intra-procedural completo até o sink; "
                                    "alcançabilidade externa e impacto ainda não demonstrados.",
            })
        if err:
            symbols.append({"name": "<syntax-error>", "line": 0, "kind": err})

    non_code = doc_lines(text) if lang == "Python" else set()
    comment_starts = ("#", "//", "/*", "* ", "--") if lang not in ("YAML", "Dockerfile", "Shell") else ("#",)
    for rule in rules_for(lang):
        if test_file and rule.category not in ("credentials",):
            continue
        for i, line in enumerate(lines, 1):
            if len(line) > 2000 or not rule.rx.search(line):
                continue
            if rule.category != "credentials" and (i in non_code or line.lstrip().startswith(comment_starts)
                                                   and not line.startswith("#!")):
                continue
            if rule.ex and rule.ex.search(line):
                continue
            if (i, rule.cwe) in flow_lines:
                continue
            found.append({
                "title": rule.title, "category": rule.category, "cwe": rule.cwe, "file": rel, "line": i,
                "snippet": line.strip()[:240], "language": lang, "rule_id": rule.id,
                "security_area": rule.area, "confidence": rule.confidence, "state": "HYPOTHESIS",
                "potential_impact": rule.impact, "preconditions": list(rule.preconditions),
                "function": enclosing_symbol(lang, lines, i),
            })

    for t in toctou_checks(lang, lines):
        found.append({
            "title": f"Verificação seguida de uso do mesmo caminho (`{t['var']}`) — TOCTOU potencial",
            "category": "race", "cwe": "CWE-367", "file": rel, "line": t["line"],
            "snippet": lines[t["line"] - 1].strip()[:240], "language": lang, "rule_id": f"{lang.lower()}.toctou",
            "security_area": "toctou", "confidence": "low", "state": "HYPOTHESIS",
            "function": enclosing_symbol(lang, lines, t["line"]),
            "flow": [{"file": rel, "line": t["line"], "code": lines[t["line"] - 1].strip()[:200], "role": "check"},
                     {"file": rel, "line": t["use_line"], "code": lines[t["use_line"] - 1].strip()[:200],
                      "role": "use"}],
            "potential_impact": "Troca do arquivo (ex.: symlink) entre a verificação e o uso se um ator com "
                                "menos privilégio controlar o diretório.",
        })
    if not test_file:
        existing_keys = {(f["line"], f["category"]) for f in found}
        for fd in flow_intrafile(lang, lines, rel) + promise_findings(lang, lines, rel):
            # mantém regra + fluxo: fluxo é evidência a mais, não apaga o sinal original
            found.append(fd)
    if not symbols and lang in SYMBOL_RX:
        rx = SYMBOL_RX[lang]
        for i, line in enumerate(lines, 1):
            m = rx.search(line)
            if m:
                name = next((g for g in m.groups() if g), "")
                if name and name not in ("if", "for", "while", "switch", "return", "catch"):
                    symbols.append({"name": name, "line": i, "kind": "function"})
    for f in found:
        f["context"] = extract_context(rel, lang, lines, f["line"], f.get("function", ""))
        if not f.get("function"):
            f["function"] = f["context"].get("function", "")
        f["snippet"] = redact(f["snippet"])
        f["snippet_sha256"] = sha256_bytes(f["snippet"].encode())
        f["security_area_label"] = AREAS.get(f["security_area"], f["security_area"])
    return found, symbols[:500]


# ---------------------------------------------------------------- driver
def scan(root: Path, inv, db, task=None, limits: dict | None = None, subpath: str = "",
         project_key: str = "") -> dict:
    limits = limits or {}
    root = Path(root).resolve()
    max_bytes = int(limits.get("max_file_bytes", 1_000_000))
    every = int(limits.get("checkpoint_every_files", 50))
    max_files = int(limits.get("max_files", 200_000))
    project_key = f"{project_key or inv.project}#a{ANALYZER_VERSION}"
    cursor = (task.cursor.get("scan_done", 0) if task else 0)
    stats = inv.stats.setdefault("scan", {"files_seen": 0, "files_analyzed": 0, "reused": 0, "skipped_large": 0,
                                          "findings_dropped_cap": 0, "symbols": 0})
    from ..method import apply_ranking, load_local_issues
    if root.is_dir():
        inv.stats["issue_first"] = load_local_issues(root)
    existing = {(f.file, f.line, f.cwe, f.rule_id) for f in inv.findings}
    total_estimate = max(1, int(inv.project_info.get("file_count") or 1))
    idx = 0
    for p in iter_files(root, subpath):
        idx += 1
        if idx > max_files:
            inv.limitations.append(f"Limite de {max_files} arquivos atingido; análise parcial.")
            break
        if idx <= cursor:
            continue                       # already processed before the checkpoint
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        if task:
            task.update(step="static", current=rel, progress=min(0.99, idx / total_estimate), scan_done=idx - 1)
        stats["files_seen"] += 1
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_size > max_bytes:
            stats["skipped_large"] += 1
            continue
        lang = detect_language(p)
        row = db.query("SELECT size, mtime, sha256, findings_json FROM file_index WHERE project=? AND path=?",
                       (project_key, rel))
        cached = None
        data = p.read_bytes()
        digest = sha256_bytes(data)
        if row and row[0]["sha256"] == digest and row[0]["findings_json"]:
            cached = json.loads(row[0]["findings_json"])
            stats["reused"] += 1
            found, symbols = cached["findings"], cached["symbols"]
        else:
            text = data.decode("utf-8", errors="ignore")
            found, symbols = analyze_file(p, rel, text, lang)
            db.execute("INSERT OR REPLACE INTO file_index VALUES (?,?,?,?,?,?,?,?)",
                       (project_key, rel, st.st_size, st.st_mtime, digest, lang, now_iso(),
                        json.dumps({"findings": found, "symbols": symbols}, ensure_ascii=False)))
        del data
        stats["files_analyzed"] += 1
        stats["symbols"] += len(symbols)
        inv.files_analyzed.append(rel) if len(inv.files_analyzed) < 20000 else None
        for fd in found:
            key = (fd["file"], fd["line"], fd["cwe"], fd["rule_id"])
            if key in existing:
                continue
            if len(inv.findings) >= MAX_STORED_FINDINGS:
                stats["findings_dropped_cap"] += 1
                continue
            existing.add(key)
            # 2.1: fora de produção (CI/workflow/teste/exemplo/docs/fixture) nunca
            # vira achado do topo — vai para descartados/ruído com motivo.
            prod, why_not = classify_path(fd["file"])
            if not prod:
                inv.discarded.append({
                    "file": fd["file"], "line": fd["line"], "title": fd["title"],
                    "rule_id": fd["rule_id"],
                    "reason": f"fora de produção: {why_not}"})
                continue
            # descarte registrado (nunca silencioso): guard próximo + sinal fraco + sem fluxo
            ctx = fd.get("context") or {}
            if ctx.get("guards") and fd.get("confidence") == "low" and not fd.get("flow") \
                    and fd.get("rule_id") != "method.promise_vs_code":
                inv.discarded.append({
                    "file": fd["file"], "line": fd["line"], "title": fd["title"],
                    "rule_id": fd["rule_id"],
                    "reason": "guard/validação próximo no contexto e sinal fraco sem fluxo; "
                              "reabrir se provar que o guard não bloqueia",
                    "guards": ctx["guards"][:3]})
                continue
            f = Finding(**{k: v for k, v in fd.items() if k in Finding.__dataclass_fields__})
            ev = inv.add_evidence(EvidenceRecord(
                kind="dataflow" if f.flow and f.rule_id == "py.flow" else "static_match",
                summary=f"{f.rule_id} em {f.file}:{f.line}", executed=True,
                data={"file": f.file, "line": f.line, "snippet_sha256": f.snippet_sha256, "rule": f.rule_id},
            ))
            f.evidence_ids.append(ev.id)
            f.history.append({"from": None, "to": f.state, "justification": "Sinal estático registrado",
                              "evidence": [ev.id], "actor": "static", "ts": now_iso()})
            inv.findings.append(f)
        if task:
            if idx % every == 0:
                task.cursor["scan_done"] = idx
                inv.save(db)
            task.cursor["scan_done"] = idx
            task.control.safe_point()
    if task:
        task.cursor["scan_done"] = idx
    apply_ranking(inv)
    stats["discarded_with_reason"] = len(inv.discarded)
    stats["top_score"] = max([getattr(f, "score", 0) for f in inv.findings], default=0)
    if stats["findings_dropped_cap"]:
        inv.limitations.append(f"{stats['findings_dropped_cap']} sinais de baixa prioridade não armazenados "
                               f"(limite de {MAX_STORED_FINDINGS} para caber em pouca RAM).")
    return stats

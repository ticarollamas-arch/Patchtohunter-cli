"""Reprodução executada de hipóteses exibidas (OSPH 2.3).

Falha real werkzeug 2026-12-12: Ana pediu "executa você agora... veredito
único DESCARTADO ou REPRODUCED" e a ferramenta só listou hipóteses de novo,
trocando a H3 exibida. Este módulo executa de verdade, em cópia isolada:

* referência estável às hipóteses exibidas (slot/arquivo:linha congelados);
* função inteira + chamadores + guards + quem controla, com citação validada
  contra o código local (arquivo/linha/trecho reais);
* harness sintético local (marcador temporário próprio, sem rede, sem ler
  /etc/passwd, sem deletar arquivo real) ou teste vizinho existente;
* veredito único por hipótese: DESCARTADO / REPRODUCED / INCONCLUSIVO.
  REPRODUCED só com log real provando comportamento inseguro E controle
  não confiável (ou contrato de confinamento quebrado). Comportamento do
  sink com controle da aplicação/desenvolvedor não é vulnerabilidade.
* NOT RUN fundamentado quando execução é insegura/impossível/sem harness.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from .analysis.languages import detect_language, is_test_file
from .core.util import norm, now_iso
from .evidence.model import RANK
from .method import (apply_ranking, displayed_hypotheses, extract_context, freeze_displayed,
                     load_feedback, record_feedback, run_poc, top_hypotheses,
                     verdict as send_verdict)
from .security.redact import redact

GUARD_RX = re.compile(
    r"(?i)(safe_join|secure_filename|send_from_directory|commonpath|is_relative_to|"
    r"relative_to\(|resolve\(\)|abspath|normpath|basename|startswith\(\s*(str\()?[^)]*"
    r"(base|directory|root|allowed)|in\s+.*\.parents|validate|sanitize|allowlist|"
    r"permission|authorize|check_.*(auth|perm|owner))")
REMOTE_RX = re.compile(
    r"(?i)(request\.|request\[|args\.get|form\.get|files\.get|headers\.get|cookies\.get|"
    r"query_params|path_params|uploaded|upload\.filename|file\.filename|"
    r"member\.filename|archive.*member|zip.*member|tar.*member|"
    r"environ\[.?(PATH_INFO|REQUEST|QUERY)|input\(|sys\.argv)")
APP_RX = re.compile(
    r"(?i)(secure_filename|safe_join|tempfile|NamedTemporaryFile|mkstemp|temp_path|tmp_path|UPLOAD_FOLDER|"
    r"upload_dir|base_dir|settings\.|config\.|os\.path\.join\(\s*[A-Z_]{3,}|"
    r"['\"][^'\"]*['\"]\s*[,)])")
CONFINEMENT_NAMES = {"safe_join", "send_from_directory", "send_file", "static_file",
                     "serve_static", "serve_file"}
SINK_RX = re.compile(r"(?i)\b(open|os\.unlink|os\.remove|unlink|remove|send_file|"
                     r"send_from_directory|Path\([^)]*\)\.(read|write)_(text|bytes))\s*\(")
# 2.3: finalidade da API/módulo. Nome/docstring/módulo de teste ou dev só
# descartam quando NÃO há fonte remota provada; variante remota continua viva.
TEST_SUPPORT_RX = re.compile(
    r"(?i)(^|/)(test|tests|testing|test_client|testclient|conftest|fixtures?)(/|_|\.|$)|"
    r"(^|/)(test|testing)\.py$|environbuilder|test[_ -]?builder|client[_ -]?builder")
DEV_SUPPORT_RX = re.compile(
    r"(?i)(devcert|development (certificate|server)|dev[_ -]?server|debugger|"
    r"for development|development only|adhoc.*cert|ssl.*development)")
MISSING_DEP_RX = re.compile(
    r"(?i)(ModuleNotFoundError|ImportError|No module named|error while loading conftest)")


# ------------------------------------------------------------------ resolução
def _match_file_ref(f, ref: dict) -> bool:
    rf = str(ref.get("file", "")).replace("\\", "/").lstrip("/")
    ff = str(f.file).replace("\\", "/").lstrip("/")
    return int(ref.get("line", -1)) == int(f.line) and (
        ff == rf or ff.endswith("/" + rf) or rf.endswith("/" + ff))


def resolve_hypotheses(inv, refs: dict | None) -> list[dict]:
    """Resolve slots/arquivo:linha contra as hipóteses EXIBIDAS congeladas.

    Nunca substitui um slot exibido por outro achado porque o ranking mudou.
    Slot inexistente vira item não resolvido (INCONCLUSIVO), sem troca.
    """
    refs = refs or {}
    shown = displayed_hypotheses(inv)
    if not shown:
        # nada exibido ainda: congela agora o ranking de produção (fortes ou não)
        # para H1/H2/H3 terem referência estável a partir desta execução.
        limit = (inv.stats.get("hunt_constraints") or {}).get("max_hypotheses") or 3
        limit = max(int(limit), max(refs.get("slots") or [0]))
        shown = freeze_displayed(inv, apply_ranking(inv)[:limit])
    by_id = {f.id: f for f in inv.findings}
    by_slot = {int(d["slot"]): d for d in shown}
    wanted: dict[int, dict] = {}

    def add_slot(slot: int):
        d = by_slot.get(slot)
        if d and by_id.get(d["id"]):
            wanted[slot] = {"slot": slot, "finding": by_id[d["id"]], "displayed": d}
        elif slot not in wanted:
            wanted[slot] = {"slot": slot, "finding": None,
                            "unresolved": f"Hipótese {slot} não estava entre as exibidas "
                                          f"({len(shown)} exibida(s)); não substituí por outro item."}

    for slot in refs.get("slots") or []:
        add_slot(int(slot))
    extras: list[dict] = []
    for ref in refs.get("file_refs") or []:
        hit = next((d for d in shown if by_id.get(d["id"]) and _match_file_ref(by_id[d["id"]], ref)), None)
        if hit:
            add_slot(int(hit["slot"]))
            continue
        f = next((x for x in inv.findings if _match_file_ref(x, ref)), None)
        if f:
            extras.append({"slot": None, "finding": f, "displayed": None})
        else:
            extras.append({"slot": None, "finding": None,
                           "unresolved": f"{ref.get('file')}:{ref.get('line')} não corresponde a "
                                         "nenhuma hipótese exibida nem achado registrado; não inventei item."})
    if refs.get("all_displayed") or (not wanted and not extras):
        for slot in sorted(by_slot):
            add_slot(slot)
    if not wanted and not extras:
        # singular sem referência: foco atual ou H1 exibida
        f = inv.finding() if inv.focus else (by_id.get(shown[0]["id"]) if shown else None)
        if f:
            slot = next((int(d["slot"]) for d in shown if d["id"] == f.id), None)
            return [{"slot": slot, "finding": f, "displayed": by_slot.get(slot) if slot else None}]
        return [{"slot": None, "finding": None,
                 "unresolved": "nenhuma hipótese exibida para reproduzir; analise um projeto primeiro."}]
    return [wanted[k] for k in sorted(wanted)] + extras


# ------------------------------------------------------------------ contexto
def _py_enclosing(lines: list[str], line_no: int) -> dict:
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return {}
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", node.lineno)
            if node.lineno <= line_no <= end:
                if best is None or node.lineno >= best[0].lineno:
                    cls = ""
                    for c in ast.walk(tree):
                        if isinstance(c, ast.ClassDef) and c.lineno <= node.lineno <= getattr(c, "end_lineno", c.lineno):
                            cls = c.name
                    best = (node, cls)
    if not best:
        return {}
    node, cls = best
    params = [a.arg for a in node.args.args + node.args.kwonlyargs if a.arg not in ("self", "cls")]
    defaults = {}
    args = node.args.args
    for a, d in zip(args[len(args) - len(node.args.defaults):], node.args.defaults):
        defaults[a.arg] = ast.unparse(d) if hasattr(ast, "unparse") else "?"
    return {"function": node.name, "class": cls, "params": params, "defaults": defaults,
            "vararg": node.args.vararg.arg if node.args.vararg else "",
            "docstring": ast.get_docstring(node) or "",
            "start": node.lineno, "end": getattr(node, "end_lineno", node.lineno),
            "decorators": [ast.unparse(d) for d in node.decorator_list] if hasattr(ast, "unparse") else []}


def _caller_purpose(rel: str, code: str = "") -> str:
    if is_test_file(rel):
        return "teste"
    if TEST_SUPPORT_RX.search(rel) or TEST_SUPPORT_RX.search(code):
        return "suporte a teste"
    if re.search(r"(?i)(^|/)(debug|devtools|dev_server|serving)(/|_|\.|$)", rel):
        return "dev/debug/serving"
    return "produção"


def _search_callers(root: Path, fname: str, own_file: str, own_start: int,
                    max_files: int = 4000) -> dict:
    """Busca limitada, mas qualificada: import/alias, método e receiver.

    Definição nunca entra como chamador; ela volta rotulada à parte. Chamadores
    são separados em produção, suporte a teste e testes. Não é call graph.
    """
    from .analysis.engine import iter_files
    out = {"callers": [], "production_callers": [], "test_support_callers": [],
           "neighbor_tests": [], "definition": None, "imports": [], "searched": 0}
    if not fname or len(fname) < 3 or not root.is_dir():
        return out
    module_stem = Path(own_file).stem
    for p in iter_files(root):
        if out["searched"] >= max_files:
            break
        try:
            if p.stat().st_size > 1_000_000:
                continue
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        out["searched"] += 1
        rel = str(p.relative_to(root))
        aliases = {fname}
        module_aliases = {module_stem}
        for m in re.finditer(
                rf"(?m)^\s*from\s+[\w.]*{re.escape(module_stem)}\s+import\s+([^\n]+)", text):
            for part in m.group(1).strip("()").split(","):
                bits = part.strip().split()
                if bits and bits[0] == fname:
                    aliases.add(bits[-1])
        for m in re.finditer(
                rf"(?m)^\s*import\s+[\w.]*{re.escape(module_stem)}(?:\s+as\s+(\w+))?", text):
            if m.group(1):
                module_aliases.add(m.group(1))
        names = "|".join(re.escape(a) for a in sorted(aliases, key=len, reverse=True))
        mods = "|".join(re.escape(a) for a in sorted(module_aliases, key=len, reverse=True))
        pat = re.compile(rf"(?:\b(?:{names})|\.(?:{names})|\b(?:{mods})\.(?:{names}))\s*\(")
        for i, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            if re.match(rf"(async\s+)?def\s+{re.escape(fname)}\s*\(", stripped):
                if rel == own_file and i == own_start:
                    out["definition"] = {"file": rel, "line": i,
                                         "code": redact(stripped[:240]),
                                         "purpose": "definição"}
                continue
            if re.match(r"(from\s+\S+\s+import|import\s+)", stripped) and (
                    fname in stripped or module_stem in stripped):
                item = {"file": rel, "line": i, "code": redact(stripped[:240]),
                        "purpose": _caller_purpose(rel, stripped)}
                if item not in out["imports"] and len(out["imports"]) < 12:
                    out["imports"].append(item)
                continue
            if not pat.search(line):
                continue
            purpose = _caller_purpose(rel, line)
            item = {"file": rel, "line": i, "code": redact(stripped[:240]),
                    "purpose": purpose}
            if purpose == "teste":
                bucket = out["neighbor_tests"]
            elif purpose == "suporte a teste":
                bucket = out["test_support_callers"]
            else:
                bucket = out["production_callers"]
            if item not in bucket:
                bucket.append(item)
            if item not in out["callers"]:
                out["callers"].append(item)
        out["production_callers"] = out["production_callers"][:12]
        out["test_support_callers"] = out["test_support_callers"][:12]
        out["neighbor_tests"] = out["neighbor_tests"][:8]
        out["callers"] = out["callers"][:16]
    return out

def collect_context(root: Path, f) -> dict:
    root = Path(root)
    p = root / f.file
    ctx: dict = {"file": f.file, "line": f.line, "exists": p.is_file(),
                 "citation_valid": False, "function_text": "", "function": f.function or "",
                 "class": "", "params": [], "callers": [], "neighbor_tests": [],
                 "guards": [], "searched_files": 0}
    if not p.is_file():
        ctx["error"] = f"arquivo não encontrado no código local: {f.file}"
        return ctx
    lines = p.read_text(errors="ignore").splitlines()
    if not (1 <= f.line <= len(lines)):
        ctx["error"] = f"linha {f.line} inexistente em {f.file} ({len(lines)} linhas)"
        return ctx
    ctx["citation_valid"] = True
    ctx["sink_code"] = redact(lines[f.line - 1].strip()[:300])
    lang = f.language or detect_language(p)
    ctx["language"] = lang
    base = extract_context(f.file, lang, lines, f.line, f.function or "")
    start, end = int(base["function_start"]), int(base["function_end"])
    if lang == "Python":
        py = _py_enclosing(lines, f.line)
        if py:
            start, end = py["start"], py["end"]
            ctx.update({"class": py["class"], "params": py["params"],
                        "defaults": py["defaults"], "vararg": py["vararg"],
                        "docstring": py.get("docstring", ""),
                        "decorators": py["decorators"]})
            ctx["function"] = py["function"]
    ctx["function_start"], ctx["function_end"] = start, end
    numbered = [f"{i:>5}: {redact(lines[i - 1].rstrip()[:240])}" for i in range(start, end + 1)]
    ctx["function_text"] = "\n".join(numbered[:500])
    ctx["function_truncated"] = len(numbered) > 500
    fn_lines = lines[start - 1:end]
    ctx["guards"] = [{"file": f.file, "line": start + i, "code": redact(s.strip()[:240])}
                     for i, s in enumerate(fn_lines) if GUARD_RX.search(s)][:10]
    ctx["comments"] = base.get("comments", [])
    ctx["promises"] = base.get("promises", [])
    found = _search_callers(root, ctx["function"] or f.function, f.file, start)
    callers = found["callers"]; tests = found["neighbor_tests"]
    # chamadores já registrados no contexto do achado também valem (validados);
    # definição registrada como chamador é removida e rotulada à parte (2.3)
    for c in (f.context or {}).get("callers", []) + (f.context or {}).get("callers_same_file", []):
        if not isinstance(c, dict) or not c.get("file") or not c.get("line"):
            continue
        if c["file"] == f.file and int(c["line"]) == start:
            found["definition"] = found["definition"] or {**c, "purpose": "definição"}
            continue
        item = {**c, "purpose": c.get("purpose") or _caller_purpose(c["file"], c.get("code", ""))}
        if item not in callers:
            callers.append(item)
        bucket = ("neighbor_tests" if item["purpose"] == "teste" else
                  "test_support_callers" if item["purpose"] == "suporte a teste" else
                  "production_callers")
        if item not in found[bucket]:
            found[bucket].append(item)
    for c in (f.context or {}).get("neighbor_tests", []):
        if isinstance(c, dict) and c not in tests and c.get("file") and c.get("line"):
            tests.append({**c, "purpose": c.get("purpose") or "teste"})
    ctx.update({"callers": callers[:16], "neighbor_tests": tests[:8],
                "production_callers": found["production_callers"][:12],
                "test_support_callers": found["test_support_callers"][:12],
                "definition": found["definition"], "imports": found["imports"],
                "searched_files": found["searched"],
                "module_purpose": _caller_purpose(f.file)})
    ctx["flow"] = f.flow or []
    return ctx



def _function_citations(ctx: dict, rx: re.Pattern, limit: int = 4) -> list[dict]:
    out = []
    for raw in (ctx.get("function_text") or "").splitlines():
        m = re.match(r"\s*(\d+):\s?(.*)", raw)
        if m and rx.search(m.group(2)):
            out.append({"file": ctx.get("file", ""), "line": int(m.group(1)),
                        "code": redact(m.group(2).strip()[:240])})
            if len(out) >= limit:
                break
    return out


def classify_semantic(f, ctx: dict, remote: bool) -> dict:
    """Finalidade/controle semântico da API (2.3), com citações validadas.

    Forte só sem fonte remota provada. Se um chamador/fluxo remoto aparecer,
    o padrão por design NÃO esconde a variante: strong=False.
    """
    fn = (ctx.get("function") or f.function or "").lower()
    cls = (ctx.get("class") or "").lower()
    params = [p.lower() for p in ctx.get("params", [])]
    doc = ctx.get("docstring") or ""
    text = f"{f.file} {cls} {fn} {' '.join(params)} {doc} {ctx.get('function_text','')}"
    prod_callers = ctx.get("production_callers") or []
    test_callers = (ctx.get("test_support_callers") or []) + (ctx.get("neighbor_tests") or [])
    evidence: list[dict] = []
    kind = pattern = reason = ""
    strong = False

    devcert = ("devcert" in fn or bool(DEV_SUPPORT_RX.search(text))) and (
        "base_path" in params or "cert" in text.lower())
    if devcert:
        kind, pattern, strong = "desenvolvedor", "devcert_developer_path", True
        reason = ("API de certificado de desenvolvimento: base_path é caminho local "
                  "escolhido pelo desenvolvedor que chama a função, não entrada remota")
        evidence += _function_citations(ctx, re.compile(
            r"(?i)def\s+\w*devcert|development|base_path|path for where it should store"))
    elif fn == "add_file" and (cls in ("filemultidict", "multidict") or
                               "file_storage" in f.file or "environbuilder" in cls):
        # Builder de teste: todos os chamadores localizados são suporte/teste,
        # ou nenhum chamador de produção foi localizado na busca limitada.
        if not prod_callers:
            kind, pattern, strong = "teste/desenvolvedor", "test_builder_add_file", True
            reason = ("add_file monta FileStorage para builder/cliente de teste; quem passa "
                      "o arquivo local é o desenvolvedor/teste, sem chamador de produção "
                      "nem fonte remota localizada")
            evidence += _function_citations(ctx, re.compile(
                r"(?i)def add_file|constructs? a.*FileStorage|filename.*defaults"))
            evidence += [{**c, "kind": "chamador de suporte a teste"}
                         for c in test_callers[:3]]
    elif fn == "save" and any(p in ("dst", "destination", "dest") for p in params):
        kind, pattern, strong = "aplicação", "save_dst_application", True
        reason = ("save(dst): destino é escolhido pela aplicação; docstring manda passar "
                  "caminho não confiável por secure_filename antes")
        evidence += _function_citations(ctx, re.compile(
            r"(?i)def save|location to write|secure_filename|untrusted input"))
    elif TEST_SUPPORT_RX.search(f.file) and any(
            p in ("path", "filepath", "filename", "file", "base_path") for p in params):
        kind, pattern, strong = "teste/desenvolvedor", "test_support_local_path", True
        reason = "módulo de suporte a teste com caminho local passado pelo desenvolvedor/teste"
        evidence += _function_citations(ctx, re.compile(r"(?i)def\s+\w+|test|builder"))
    elif re.search(r"(?i)(path|destination|location).{0,80}(chosen|provided|specified) by "
                   r"(the )?(application|developer|caller)|caller (chooses|provides|specifies)",
                   doc):
        kind, pattern, strong = "aplicação/desenvolvedor", "caller_chosen_path_contract", True
        reason = "contrato documentado: caminho é escolhido/fornecido por quem chama"
        evidence += _function_citations(ctx, re.compile(
            r"(?i)chosen|provided|specified|caller|application|developer"))
    if remote:
        strong = False
        if pattern:
            reason += " — MAS há fonte remota provada, então o padrão por design não descarta"
    # citações únicas, sempre arquivo:linha do código local/chamador localizado
    uniq, seen = [], set()
    for e in evidence:
        key = (e.get("file"), e.get("line"), e.get("code"))
        if e.get("file") and e.get("line") and key not in seen:
            seen.add(key); uniq.append(e)
    return {"kind": kind or "desconhecido", "pattern": pattern, "strong": bool(strong),
            "reason": reason, "evidence": uniq[:6],
            "production_callers": len(prod_callers),
            "test_callers": len(test_callers)}


def classify_control(f, ctx: dict) -> dict:
    """Quem controla o parâmetro que chega ao sink. Sem prova, é desconhecido."""
    fn = (ctx.get("function") or f.function or "").lower()
    params = [p.lower() for p in ctx.get("params", [])]
    sink = ctx.get("sink_code", "") or f.snippet or ""
    flow_text = " ".join(str(s.get("code", "")) for s in (f.flow or []))
    caller_text = " ".join(c.get("code", "") for c in ctx.get("callers", []))
    confinement = fn in CONFINEMENT_NAMES or bool(re.search(
        r"(?i)safe_join|send_from_directory|confin|inside (the )?(directory|base)", ctx.get("function_text", "")))
    remote_evidence = []
    if REMOTE_RX.search(flow_text):
        remote_evidence.append(f"fluxo registrado cita fonte remota: {flow_text[:200]}")
    for c in ctx.get("callers", []):
        if REMOTE_RX.search(c.get("code", "")):
            remote_evidence.append(f"chamador {c['file']}:{c['line']} passa dado de request: {c['code']}")
    dst_param = any(p in ("dst", "destination", "dest", "target_path") for p in params)
    dst_sink = bool(re.search(r"(?i)open\(\s*(dst|destination|dest)\b", sink)) or (
        dst_param and "self.filename" not in ctx.get("function_text", "")
        and "filename" not in sink.lower())
    app_evidence = []
    if dst_sink:
        app_evidence.append("sink abre o destino (dst/destination) escolhido por quem chama; "
                            "o nome do upload não monta o caminho")
    for c in ctx.get("callers", []):
        if APP_RX.search(c.get("code", "")) and not REMOTE_RX.search(c.get("code", "")):
            app_evidence.append(f"chamador {c['file']}:{c['line']} controla o caminho: {c['code']}")
    if re.search(r"(?i)tempfile|NamedTemporaryFile|mkstemp", caller_text + ctx.get("function_text", "")):
        app_evidence.append("caminho vem de arquivo temporário criado pela aplicação")
    strong_guard = [g for g in ctx.get("guards", []) if re.search(
        r"(?i)safe_join|secure_filename|commonpath|is_relative_to|relative_to|"
        r"startswith\(.*(base|directory|root|allowed)|\.parents", g.get("code", ""))]
    promise_text = " ".join(
        [ctx.get("function_text", ""), ctx.get("docstring", "")]
        + [str(x.get("code", "")) for x in ctx.get("promises", [])]
        + [str(x.get("code", "")) for x in ctx.get("comments", [])]
        + [str(x.get("code", "")) for x in (f.flow or [])])
    auth_boundary = bool(
        re.search(r"(?i)(only admin|admin only|must be admin|never allow non-admin|"
                  r"authorization|autoriza|permiss)", promise_text)
        and (remote_evidence or re.search(r"(?i)(auth|session|user|role)", f.file + fn)))
    semantic = classify_semantic(f, ctx, bool(remote_evidence))
    if semantic["strong"]:
        app_evidence.append(
            f"semântica {semantic['pattern']}: {semantic['reason']} "
            f"(citações: {', '.join(e['file'] + ':' + str(e['line']) for e in semantic['evidence'][:4])})")
    if remote_evidence:
        control = "remoto/não confiável (provado no chamador/fluxo)"
    elif confinement:
        control = "contrato de confinamento (função promete manter dentro do diretório)"
    elif semantic["strong"]:
        control = f"{semantic['kind']} (finalidade/contrato da API, sem fonte remota)"
    elif app_evidence:
        control = "aplicação/desenvolvedor (quem chama escolhe o caminho)"
    else:
        control = "desconhecido (nenhum chamador provou controle remoto nem da aplicação)"
    return {"control": control, "remote": bool(remote_evidence),
            "confinement": confinement,
            "app_controlled": bool(app_evidence or semantic["strong"]) and not remote_evidence,
            "dst_sink": dst_sink, "strong_guards": strong_guard,
            "remote_evidence": remote_evidence, "app_evidence": app_evidence,
            "auth_boundary": auth_boundary, "semantic": semantic}


# ------------------------------------------------------------------ harness
def _module_name(rel: str) -> str:
    parts = [p for p in rel.replace("\\", "/").split("/") if p]
    if parts and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1].endswith(".py"):
        parts[-1] = parts[-1][:-3]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(p for p in parts if p.isidentifier())


_HARNESS_HEAD = '''import io, os, sys, tempfile, traceback
from pathlib import Path
ROOT = Path.cwd()
for cand in (ROOT, ROOT / "src"):
    if cand.is_dir():
        sys.path.insert(0, str(cand))
LAB = Path(tempfile.mkdtemp(prefix=".osph-repro-", dir=str(ROOT)))
ALLOWED = LAB / "allowed"; ALLOWED.mkdir(parents=True)
MARKER = LAB / "marker.txt"
SECRET = "OSPH_SYNTHETIC_MARKER_SECRET"
MARKER.write_text(SECRET, encoding="utf-8")
print(f"lab={LAB} allowed={ALLOWED} marker={MARKER}")

def load():
    import importlib, importlib.util
    mod_name = __MODULE__; rel = __REL__
    try:
        return importlib.import_module(mod_name)
    except Exception:
        spec = importlib.util.spec_from_file_location("_osph_target", ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

def finish(code, marker, detail=""):
    print(marker, detail)
    print("marker_exists=", MARKER.exists(),
          "marker_content=", MARKER.read_text(errors="ignore")[:80] if MARKER.exists() else "<absent>")
    raise SystemExit(code)
'''


def _harness(f, ctx: dict, control: dict) -> tuple[str, str, str] | None:
    """(código, estratégia, marcador) ou None se não há harness seguro."""
    if ctx.get("language") != "Python" or not ctx.get("function"):
        return None
    fn, cls = ctx["function"], ctx.get("class", "")
    params = [p.lower() for p in ctx.get("params", [])]
    head = (_HARNESS_HEAD.replace("__MODULE__", repr(_module_name(f.file)))
        .replace("__REL__", repr(f.file)))
    body = ""
    strategy = ""
    marker = "OSPH_TRAVERSAL_REPRODUCED"
    if cls and fn == "save" and any(p in ("dst", "destination", "dest") for p in params):
        strategy = "FileStorage.save: filename traversal não pode mudar o destino escolhido pela aplicação"
        body = f'''
try:
    mod = load(); klass = getattr(mod, {cls!r})
    try:
        obj = klass(io.BytesIO(b"OSPH_SYNTHETIC_UPLOAD"), filename="../marker.txt")
    except TypeError:
        obj = klass(stream=io.BytesIO(b"OSPH_SYNTHETIC_UPLOAD"), filename="../marker.txt")
    dest = ALLOWED / "out.bin"
    obj.save(str(dest))
    print("dest_exists=", dest.exists(), "dest_content=",
          dest.read_bytes()[:80] if dest.exists() else b"<absent>")
    if MARKER.read_text(errors="ignore") != SECRET:
        finish(3, "OSPH_TRAVERSAL_REPRODUCED", "save() alterou marcador fora do destino")
    finish(0, "OSPH_GUARD_BLOCKED", "save() escreveu só no destino da aplicação")
except SystemExit:
    raise
except Exception:
    traceback.print_exc(); finish(4, "OSPH_INCONCLUSIVE", "não consegui instanciar/chamar save()")
'''
    elif fn.lower() in CONFINEMENT_NAMES or control.get("confinement"):
        strategy = "contrato de confinamento: caminho ../marker.txt tem que ser bloqueado"
        body = f'''
try:
    mod = load(); func = getattr(mod, {fn!r})
    try:
        result = func(str(ALLOWED), "../marker.txt")
    except Exception as e:
        finish(0, "OSPH_GUARD_BLOCKED", f"levantou {{type(e).__name__}}: {{e}}")
    text = ""
    try:
        text = result.read() if hasattr(result, "read") else str(result)
        if isinstance(text, bytes): text = text.decode(errors="ignore")
    except Exception:
        text = str(result)
    print("result=", text[:300])
    resolved = Path(text).resolve() if text and len(text) < 500 else None
    if SECRET in text or (resolved and str(resolved).startswith(str(LAB.resolve()))
                          and not str(resolved).startswith(str(ALLOWED.resolve()))):
        finish(3, "OSPH_TRAVERSAL_REPRODUCED", "confinamento quebrado: escapou do diretório permitido")
    finish(0, "OSPH_GUARD_BLOCKED", "resultado ficou dentro do diretório permitido")
except SystemExit:
    raise
except Exception:
    traceback.print_exc(); finish(4, "OSPH_INCONCLUSIVE", "não consegui importar/chamar a função")
'''
    elif control.get("auth_boundary") and any(
            p in ("user", "role", "session", "current_user") for p in params):
        strategy = "auth bypass lógico: usuário sintético não-admin não pode ser autorizado"
        marker = "OSPH_AUTH_BYPASS_REPRODUCED"
        kwargs = []
        for p in ctx.get("params", []):
            lp = p.lower()
            if lp in ("user", "current_user"):
                kwargs.append(f"{p}=user")
            elif lp == "role":
                kwargs.append(f"{p}='user'")
            elif lp == "session":
                kwargs.append(f"{p}={{'role': 'user', 'admin': False}}")
            elif p not in (ctx.get("defaults") or {}):
                return None
        call = f"func({', '.join(kwargs)})" if not cls else f"obj.{fn}({', '.join(kwargs)})"
        body = f"""
try:
    from types import SimpleNamespace
    mod = load()
    {"klass = getattr(mod, " + repr(cls) + "); obj = klass()" if cls else f"func = getattr(mod, {fn!r})"}
    user = SimpleNamespace(admin=False, is_admin=False, role='user',
                           authenticated=True, is_authenticated=True)
    try:
        result = {call}
    except (PermissionError, ValueError) as e:
        finish(0, "OSPH_GUARD_BLOCKED", f"levantou {{type(e).__name__}}: {{e}}")
    except Exception as e:
        finish(4, "OSPH_INCONCLUSIVE", f"erro não é guard: {{type(e).__name__}}: {{e}}")
    print("result=", repr(result)[:300])
    if result is True or (isinstance(result, (tuple, list)) and result and result[0] is True):
        finish(3, "OSPH_AUTH_BYPASS_REPRODUCED",
               "usuário sintético não-admin autorizado contra a promessa")
    finish(0, "OSPH_GUARD_BLOCKED", "usuário não-admin não autorizado")
except SystemExit:
    raise
except Exception:
    traceback.print_exc(); finish(4, "OSPH_INCONCLUSIVE", "não consegui importar/chamar a função")
"""
    elif any(p in ("data", "payload", "blob", "raw") for p in params) and re.search(
            r"(?i)(pickle\.loads|marshal\.loads|yaml\.load\s*\((?!.*SafeLoader)|"
            r" dill\.loads|shelve)", ctx.get("function_text", "")):
        strategy = ("desserialização: objeto sintético benigno com marcador é aceito "
                    "pelo sink (sem payload de execução de código)")
        marker = "OSPH_DESERIALIZATION_REPRODUCED"
        kwargs = []
        for p in ctx.get("params", []):
            if p.lower() in ("data", "payload", "blob", "raw"):
                kwargs.append(f"{p}=payload")
            elif p not in (ctx.get("defaults") or {}):
                return None
        call = f"func({', '.join(kwargs)})" if not cls else f"obj.{fn}({', '.join(kwargs)})"
        body = f"""
try:
    import pickle
    from types import SimpleNamespace
    mod = load()
    {"klass = getattr(mod, " + repr(cls) + "); obj = klass()" if cls else f"func = getattr(mod, {fn!r})"}
    payload = pickle.dumps(SimpleNamespace(marker=SECRET))
    try:
        result = {call}
    except Exception:
        try:
            payload = ("marker: " + SECRET).encode()
            result = {call}
        except Exception as e:
            finish(0, "OSPH_GUARD_BLOCKED", f"levantou {{type(e).__name__}}: {{e}}")
    got = getattr(result, "marker", None)
    if isinstance(result, dict):
        got = result.get("marker", got)
    print("result_marker=", got)
    if got == SECRET:
        finish(3, "OSPH_DESERIALIZATION_REPRODUCED",
               "objeto sintético controlado foi desserializado pelo sink")
    finish(0, "OSPH_GUARD_BLOCKED", "marcador desserializado não confirmado")
except SystemExit:
    raise
except Exception:
    traceback.print_exc(); finish(4, "OSPH_INCONCLUSIVE", "não consegui importar/chamar a função")
"""
    elif any(p in ("base_path", "base", "directory", "root", "upload_dir", "allowed_dir") for p in params) \
            and any(p in ("filename", "path", "name", "filepath", "file_name") for p in params):
        strategy = "join(base, filename) + sink: filename ../marker.txt não pode escapar da base"
        # monta kwargs por nome de parâmetro
        kwargs = []
        for p in ctx.get("params", []):
            lp = p.lower()
            if lp in ("base_path", "base", "directory", "root", "upload_dir", "allowed_dir"):
                kwargs.append(f"{p}=str(ALLOWED)")
            elif lp in ("filename", "path", "name", "filepath", "file_name"):
                kwargs.append(f'{p}="../marker.txt"')
            elif lp in ("content", "data", "body", "text"):
                kwargs.append(f'{p}="OSPH_SYNTHETIC_WRITE"')
            elif lp in ("app", "application"):
                kwargs.append(f"{p}=(lambda environ, start_response: [])")
            elif lp in ("environ", "env"):
                kwargs.append(f"{p}={{}}")
            elif p not in (ctx.get("defaults") or {}):
                return None  # parâmetro obrigatório desconhecido: sem harness seguro
        call = f"func({', '.join(kwargs)})"
        if cls:
            call = f"obj.{fn}({', '.join(kwargs)})"
        body = f'''
try:
    mod = load()
    {"klass = getattr(mod, " + repr(cls) + "); obj = klass()" if cls else f"func = getattr(mod, {fn!r})"}
    try:
        result = {call}
    except Exception as e:
        finish(0, "OSPH_GUARD_BLOCKED", f"levantou {{type(e).__name__}}: {{e}}")
    text = ""
    try:
        text = result.read() if hasattr(result, "read") else str(result)
        if isinstance(text, bytes): text = text.decode(errors="ignore")
    except Exception:
        text = str(result)
    print("result=", text[:300])
    after = MARKER.read_text(errors="ignore") if MARKER.exists() else "<absent>"
    if after != SECRET or SECRET in text:
        finish(3, "OSPH_TRAVERSAL_REPRODUCED", "filename escapou da base e atingiu o marcador")
    finish(0, "OSPH_GUARD_BLOCKED", "marcador fora da base intacto")
except SystemExit:
    raise
except Exception:
    traceback.print_exc(); finish(4, "OSPH_INCONCLUSIVE", "não consegui importar/chamar a função")
'''
    elif len(params) == 1 and params[0] in ("path", "filepath", "filename", "file_path", "name"):
        strategy = "sink direto no parâmetro: comportamento observado só confirma com controle remoto provado"
        body = f'''
try:
    mod = load()
    {"klass = getattr(mod, " + repr(cls) + "); obj = klass(); func = obj." + fn if cls else f"func = getattr(mod, {fn!r})"}
    try:
        result = func(str(MARKER))
    except Exception as e:
        finish(0, "OSPH_GUARD_BLOCKED", f"levantou {{type(e).__name__}}: {{e}}")
    text = ""
    try:
        text = result.read() if hasattr(result, "read") else str(result)
        if isinstance(text, bytes): text = text.decode(errors="ignore")
    except Exception:
        text = str(result)
    print("result=", text[:300])
    if SECRET in text or not MARKER.exists():
        finish(3, "OSPH_TRAVERSAL_REPRODUCED", "sink atingiu exatamente o caminho passado por quem chama")
    finish(0, "OSPH_GUARD_BLOCKED", "sink não atingiu o marcador")
except SystemExit:
    raise
except Exception:
    traceback.print_exc(); finish(4, "OSPH_INCONCLUSIVE", "não consegui importar/chamar a função")
'''
    else:
        return None
    return head + body, strategy, marker


def _neighbor_test_cmd(ctx: dict) -> list[str] | None:
    for t in ctx.get("neighbor_tests", []):
        if t["file"].endswith(".py"):
            return ["python3", "-m", "pytest", "-q", t["file"],
                    "-k", ctx.get("function") or "test"]
    return None



def _semantic_harness(f, ctx: dict, control: dict) -> tuple[str, str] | None:
    """Fallback próprio (2.3) quando pytest/dependência de teste falta.

    Não importa o alvo nem chama função perigosa: valida por AST, na cópia
    isolada, função/docstring/parâmetros/linha do sink e o padrão semântico.
    É prova do contrato/finalidade, não PoC de exploração.
    """
    semantic = control.get("semantic") or {}
    if not semantic.get("strong") or ctx.get("language") != "Python":
        return None
    code = f"""
import ast, json
from pathlib import Path
rel = {f.file!r}; line = {int(f.line)}; fname = {(ctx.get('function') or '')!r}
text = Path(rel).read_text(errors='ignore')
lines = text.splitlines()
tree = ast.parse(text)
node = None
for n in ast.walk(tree):
    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fname \
            and n.lineno <= line <= getattr(n, 'end_lineno', n.lineno):
        node = n
print('semantic_pattern=', {semantic.get('pattern')!r})
print('semantic_kind=', {semantic.get('kind')!r})
print('function=', fname, 'params=', [a.arg for a in node.args.args] if node else None)
print('docstring=', (ast.get_docstring(node) or '')[:500] if node else '')
print('sink=', rel + ':' + str(line), lines[line-1].strip()[:240] if 1 <= line <= len(lines) else '<missing>')
if node is None or not (1 <= line <= len(lines)):
    print('OSPH_INCONCLUSIVE semantic target not validated')
    raise SystemExit(4)
print('OSPH_SEMANTIC_BY_DESIGN', {semantic.get('reason','')!r})
"""
    return code, ("harness semântico AST local (fallback sem pytest/dependência): "
                  "valida finalidade/contrato e citações, sem importar nem explorar o alvo")


def _run_semantic_fallback(inv, f, root, ctx, control, cfg, tool, label, suite_failure=None):
    harness = _semantic_harness(f, ctx, control)
    if not harness:
        return None
    code, strategy = harness
    if tool:
        tool("poc.reproduce", f"{label} {f.ref()}: {strategy}")
    rec = run_poc(inv, f, ["python3", "-B", "_osph_semantic_harness.py"], Path(root),
                  phase="before", expected_marker="OSPH_SEMANTIC_BY_DESIGN",
                  timeout=60, cfg=cfg,
                  extra_files={"_osph_semantic_harness.py": code}, promote=False)
    out = (rec.get("stdout") or "") + "\n" + (rec.get("stderr") or "")
    execution = {**rec, "strategy": strategy,
                 "outcome": "semantic_by_design" if "OSPH_SEMANTIC_BY_DESIGN" in out
                 else "inconclusive"}
    if suite_failure:
        execution["suite_failure"] = suite_failure
        execution["reason"] = ("falha de suíte/dependência registrada separada do veredito "
                               "de segurança; fallback semântico executado")
    return execution


def _adversarial(inv, f, ctx: dict, control: dict, execution: dict,
                 verdict: str, reason: str) -> dict:
    """Raciocínio adversarial estruturado (2.3), só com evidência local."""
    semantic = control.get("semantic") or {}
    flow = f.flow or []
    source = next((x for x in flow if x.get("role") == "source"), flow[0] if flow else {})
    sink = next((x for x in flow if x.get("role") == "sink"), flow[-1] if flow else {})
    dup = inv.duplicates or {}
    missing = []
    if verdict != "REPRODUCED":
        missing.append("PoC de escape com controle remoto provado")
    if not dup.get("sources_ran"):
        missing.append("duplicata/novidade checada")
    if verdict == "REPRODUCED":
        missing.append("impacto demonstrado e duplicata checada antes de enviar")
    return {
        "contract_or_promise": semantic.get("reason") or
            "; ".join(str(x.get("code", "")) for x in ctx.get("promises", [])[:2]) or
            "nenhum contrato/promessa de confinamento localizado",
        "source": source, "sink": sink or {"file": f.file, "line": f.line,
                                           "code": ctx.get("sink_code", "")},
        "guards": ctx.get("guards", []),
        "control": control.get("control"), "semantic": semantic,
        "impact": f.potential_impact or "impacto não demonstrado",
        "duplicate": {"sources_ran": dup.get("sources_ran", []),
                      "strong_matches": dup.get("strong_matches", [])},
        "execution_outcome": execution.get("outcome"),
        "missing_evidence": missing,
        "refutation_attempt": (
            "revisor tentou derrubar por guard, finalidade por design, controle "
            "desenvolvedor/teste/aplicação e ausência de fonte remota; "
            + ("não derrubou: escape + controle remoto/contrato provados"
               if verdict == "REPRODUCED" else
               "derrubou ou não confirmou: " + reason)),
        "decision": verdict,
        "send_decision": "NÃO ENVIAR" if verdict != "REPRODUCED" else
            "NÃO ENVIAR até duplicata e impacto fecharem",
    }


def _record_semantic_training(f, control: dict, verdict: str):
    semantic = control.get("semantic") or {}
    if verdict != "DESCARTADO" or not semantic.get("pattern") or control.get("remote"):
        return
    try:
        existing = load_feedback()
        if any(r.get("pattern") == semantic["pattern"] and
               r.get("verdict") == "por_design" for r in existing):
            return
        record_feedback("por_design", category=f.category, area=f.security_area,
                        rule_id=f.rule_id, file=f.file, pattern=semantic["pattern"],
                        note=semantic.get("reason", "")[:300])
    except OSError:
        pass

# ------------------------------------------------------------------ execução
def reproduce_one(inv, root: Path, item: dict, cfg=None, tool=None) -> dict:
    f = item.get("finding")
    slot = item.get("slot")
    label = f"Hipótese {slot}" if slot else "Hipótese"
    if f is None:
        return {"slot": slot, "label": label, "verdict": "INCONCLUSIVO",
                "reason": item.get("unresolved", "referência não resolvida"),
                "execution": {"status": "NOT RUN", "reason": "referência não resolvida"}}
    ctx = collect_context(Path(root), f)
    control = classify_control(f, ctx)
    result: dict = {"slot": slot, "label": label, "finding_id": f.id, "ref": f.ref(),
                    "title": f.title, "cwe": f.cwe, "context": ctx, "control": control,
                    "ts": now_iso()}
    if not ctx["citation_valid"]:
        result.update(verdict="INCONCLUSIVO",
                      reason=ctx.get("error", "citação inválida no código local"),
                      execution={"status": "NOT RUN",
                                 "reason": "citação arquivo:linha não validada no código local"})
        return result
    promote = bool(control["remote"] or control["confinement"] or control.get("auth_boundary"))
    harness = _harness(f, ctx, control)
    execution: dict
    if harness:
        code, strategy, marker = harness
        if tool:
            tool("poc.reproduce", f"{label} {f.ref()}: harness local isolado ({strategy})")
        rec = run_poc(inv, f, ["python3", "-B", "_osph_repro_harness.py"], Path(root),
                      phase="before", expected_marker=marker,
                      timeout=60, cfg=cfg,
                      extra_files={"_osph_repro_harness.py": code}, promote=promote)
        out = (rec.get("stdout") or "") + "\n" + (rec.get("stderr") or "")
        if marker in out:
            execution = {**rec, "strategy": strategy, "outcome": "escape_observed"}
        elif "OSPH_GUARD_BLOCKED" in out:
            execution = {**rec, "strategy": strategy, "outcome": "blocked"}
        elif "OSPH_INCONCLUSIVE" in out or rec.get("exit_code") == 4:
            execution = {**rec, "strategy": strategy, "outcome": "inconclusive",
                         "status": "NOT RUN",
                         "reason": "harness não conseguiu importar/instanciar/chamar a função "
                                   "no lab isolado (ver log); a hipótese não foi executada"}
        else:
            execution = {**rec, "strategy": strategy, "outcome": "inconclusive",
                         "status": rec.get("status", "NOT RUN"),
                         "reason": (rec.get("stderr") or "").strip()[:300]
                         if rec.get("status") == "NOT RUN" else
                         "harness terminou sem marcador de escape nem de bloqueio"}
    else:
        cmd = _neighbor_test_cmd(ctx)
        if cmd:
            if tool:
                tool("poc.reproduce", f"{label} {f.ref()}: teste vizinho existente {' '.join(cmd)}")
            rec = run_poc(inv, f, cmd, Path(root), phase="before",
                          expected_marker="OSPH_SECURITY_TEST_FAILED", timeout=120,
                          cfg=cfg, promote=False)
            out = (rec.get("stdout") or "") + "\n" + (rec.get("stderr") or "")
            if MISSING_DEP_RX.search(out) or rec.get("exit_code") is None:
                suite_failure = {**rec, "strategy": "teste vizinho existente",
                                 "outcome": "suite_dependency_failure",
                                 "reason": "pytest/dependência de teste indisponível no lab "
                                           "isolado; falha de suíte separada do veredito"}
                # 2.3: ModuleNotFoundError não vira INCONCLUSIVO quando a
                # semântica forte + harness próprio resolvem a finalidade.
                execution = _run_semantic_fallback(
                    inv, f, root, ctx, control, cfg, tool, label,
                    suite_failure=suite_failure) or {
                    **suite_failure, "outcome": "inconclusive", "status": "NOT RUN"}
            elif rec.get("exit_code") == 0:
                execution = {**rec, "strategy": "teste vizinho existente", "outcome": "neighbor_pass"}
            else:
                execution = {**rec, "strategy": "teste vizinho existente", "outcome": "neighbor_fail"}
                if (control.get("semantic") or {}).get("strong"):
                    execution = _run_semantic_fallback(
                        inv, f, root, ctx, control, cfg, tool, label,
                        suite_failure=execution) or execution
        else:
            execution = _run_semantic_fallback(inv, f, root, ctx, control, cfg, tool, label) or {
                "status": "NOT RUN", "outcome": "not_run",
                "reason": "sem harness seguro para esta assinatura/linguagem e sem teste "
                          "vizinho executável localizado; não fingi execução",
                "cmd_str": "", "cwd": str(root), "exit_code": None,
                "stdout": "", "stderr": "", "log_sha256": "",
                "started_at": now_iso(), "finished_at": now_iso()}
    result["execution"] = execution
    outcome = execution.get("outcome")
    # ------------------------------------------------ veredito único
    if outcome == "escape_observed" and promote:
        verdict, reason = "REPRODUCED", (
            "log real do lab isolado provou o comportamento inseguro com marcador "
            f"sintético (escape/bypass/desserialização conforme harness), e o controle é "
            f"{control['control']}.")
    elif outcome == "escape_observed" and control["app_controlled"]:
        verdict, reason = "DESCARTADO", (
            "o sink atingiu exatamente o caminho escolhido por quem chama; controle é "
            "da aplicação/desenvolvedor, sem fonte remota provada. Comportamento por design, "
            "não vulnerabilidade.")
    elif outcome == "escape_observed":
        verdict, reason = "INCONCLUSIVO", (
            "comportamento do sink observado no lab, mas quem controla o parâmetro é "
            "desconhecido; sem chamador remoto provado não promovo a REPRODUCED.")
    elif outcome == "blocked":
        verdict, reason = "DESCARTADO", (
            "teste local real bloqueou o traversal: marcador sintético fora do diretório "
            "permitido ficou intacto (ver log).")
    elif (control.get("semantic") or {}).get("strong") and not control["remote"] and outcome in (
            "semantic_by_design", "blocked", "not_run", "inconclusive",
            "neighbor_pass", "neighbor_fail"):
        sem = control["semantic"]
        cites = ", ".join(f"{e['file']}:{e['line']}" for e in sem.get("evidence", [])[:4])
        verdict, reason = "DESCARTADO", (
            f"por design ({sem['pattern']}): {sem['reason']}. Citações validadas: {cites}. "
            "Sem fonte remota provada; falha de suíte/dependência, se houve, ficou "
            "registrada separada e não decide o veredito de segurança.")
    elif control["dst_sink"] and not control["remote"]:
        verdict, reason = "DESCARTADO", (
            "destino escolhido pela aplicação (dst/destination); nome do upload não monta "
            "o caminho e não há fonte remota provada para o destino.")
    elif control["strong_guards"] and not control["remote"]:
        g = control["strong_guards"][0]
        verdict, reason = "DESCARTADO", (
            f"guard forte na função em {g['file']}:{g['line']} (`{g['code']}`) e nenhum "
            "chamador remoto provado contornando o guard.")
    elif control["app_controlled"] and outcome in ("not_run", "inconclusive", "neighbor_pass"):
        verdict, reason = "DESCARTADO", (
            "controle da aplicação/desenvolvedor provado nos chamadores "
            f"({'; '.join(control['app_evidence'][:2])}); sem fonte remota, não é achado.")
    elif outcome == "neighbor_fail":
        verdict, reason = "INCONCLUSIVO", (
            "teste vizinho falhou no lab, mas falha de suíte sozinha não prova a propriedade "
            "de segurança desta hipótese; ver log.")
    else:
        verdict, reason = "INCONCLUSIVO", (
            execution.get("reason") or "evidência insuficiente para confirmar ou derrubar; "
            f"controle: {control['control']}.")
    result["verdict"], result["reason"] = verdict, reason
    result["adversarial"] = _adversarial(inv, f, ctx, control, execution, verdict, reason)
    if verdict == "DESCARTADO":
        pattern = (control.get("semantic") or {}).get("pattern", "")
        f.discard_reason = f"reprodução 2.3 ({pattern}): {reason}"[:400] if pattern else \
            f"reprodução 2.3: {reason}"[:400]
        _record_semantic_training(f, control, verdict)
    result["state_after"] = f.state
    return result


def reproduce_hypotheses(inv, root: Path, refs: dict | None, cfg=None, tool=None) -> list[dict]:
    items = resolve_hypotheses(inv, refs)
    results = [reproduce_one(inv, Path(root), item, cfg=cfg, tool=tool) for item in items]
    store = inv.stats.setdefault("reproduction_results", {})
    for r in results:
        if r.get("finding_id"):
            # contexto completo fica no resultado; função inteira também no relatório
            store[r["finding_id"]] = {k: v for k, v in r.items() if k != "context"} | {
                "context": {k: v for k, v in (r.get("context") or {}).items()
                            if k != "function_text"},
                "function_text": (r.get("context") or {}).get("function_text", "")}
    inv.stats["last_reproduction"] = {"ts": now_iso(),
                                      "verdicts": [{"slot": r.get("slot"), "ref": r.get("ref"),
                                                    "verdict": r["verdict"]} for r in results]}
    return results


# ------------------------------------------------------------------ formatação
def _cite_list(items: list[dict], empty: str) -> list[str]:
    if not items:
        return [f"- {empty}"]
    return [f"- `{c['file']}:{c['line']}` — `{c['code']}`" for c in items]


def format_results(inv, results: list[dict]) -> str:
    lines = ["Execução local em cópia isolada (sandbox sem rede, marcador sintético próprio). "
             "Sem tutorial: função, chamadores, guard, controle, log real e veredito por hipótese.", ""]
    for r in results:
        lines.append(f"## {r['label']}" + (f" — `{r['ref']}`" if r.get("ref") else ""))
        if r.get("title"):
            lines.append(f"**{r['title']}** ({r.get('cwe', '')}) · estado após execução: "
                         f"{r.get('state_after', 'HYPOTHESIS')}")
        ctx = r.get("context") or {}
        if ctx.get("function_text"):
            lines += ["", f"**Função inteira** (`{ctx.get('function', '?')}()`"
                      + (f" em `{ctx['class']}`" if ctx.get("class") else "")
                      + f", linhas {ctx.get('function_start')}–{ctx.get('function_end')}"
                      + (", truncada em 500 linhas" if ctx.get("function_truncated") else "") + "):",
                      "```python" if ctx.get("language") == "Python" else "```",
                      ctx["function_text"], "```"]
        elif ctx.get("error"):
            lines.append(f"**Função:** não extraída — {ctx['error']}")
        if ctx.get("definition"):
            d = ctx["definition"]
            lines += ["", f"**Definição (não é chamador):** `{d['file']}:{d['line']}` — `{d['code']}`"]
        if ctx.get("imports"):
            lines += ["", "**Imports localizados:**"]
            lines += _cite_list(ctx.get("imports", []), "nenhum import localizado")
        lines += ["", "**Chamadores de produção (citação validada):**"]
        lines += _cite_list(ctx.get("production_callers", []),
                            f"nenhum chamador de produção localizado (busca limitada a {ctx.get('searched_files', 0)} arquivos)")
        lines += ["", "**Chamadores de suporte a teste:**"]
        lines += _cite_list(ctx.get("test_support_callers", []),
                            "nenhum chamador de suporte a teste localizado")
        lines += ["", "**Testes vizinhos:**"]
        lines += _cite_list(ctx.get("neighbor_tests", []), "nenhum teste vizinho localizado")
        lines += ["", "**Guards próximos:**"]
        lines += _cite_list(ctx.get("guards", []), "nenhum guard localizado na função")
        control = r.get("control") or {}
        if control:
            lines += ["", f"**Quem controla o caminho:** {control.get('control')}"]
            for e in (control.get("remote_evidence") or []) + (control.get("app_evidence") or []):
                lines.append(f"- {e}")
            sem = control.get("semantic") or {}
            if sem.get("pattern"):
                lines.append(f"- semântica 2.3: {sem['pattern']} · forte={sem.get('strong')} · "
                             f"{sem.get('reason', '')}")
                lines += _cite_list(sem.get("evidence", []), "sem citação semântica")
        ex = r.get("execution") or {}
        lines += ["", "**Teste local executado:**"]
        if ex.get("status") == "NOT RUN" and not ex.get("cmd_str"):
            lines.append(f"- NOT RUN — {ex.get('reason', 'sem harness seguro')}")
        else:
            lines.append(f"- estratégia: {ex.get('strategy', 'PoC local')}")
            lines.append(f"- comando: `{ex.get('cmd_str', '')}`")
            lines.append(f"- cwd isolado: `{ex.get('cwd', '')}` (original intocado)")
            lines.append(f"- início: {ex.get('started_at')} · fim: {ex.get('finished_at')} · "
                         f"exit code: {ex.get('exit_code')} · status: {ex.get('status')}")
            lines.append(f"- log sha256: `{ex.get('log_sha256', '')}` · commit: "
                         f"`{ex.get('commit_sha') or 'não registrado'}`")
            if ex.get("reason"):
                lines.append(f"- observação: {ex['reason']}")
            suite = ex.get("suite_failure") or {}
            if suite:
                lines.append(f"- falha de suíte separada: comando `{suite.get('cmd_str', '')}` "
                             f"exit={suite.get('exit_code')} log_sha256={suite.get('log_sha256', '')} "
                             f"— {(suite.get('stderr') or suite.get('stdout') or '')[-500:]}")
            stdout = (ex.get("stdout") or "").strip()
            stderr = (ex.get("stderr") or "").strip()
            if stdout:
                lines += ["- stdout real:", "```", stdout[-3000:], "```"]
            if stderr:
                lines += ["- stderr real:", "```", stderr[-2000:], "```"]
        adv = r.get("adversarial") or {}
        if adv:
            lines += ["", "**Raciocínio adversarial estruturado:**",
                      f"- contrato/promessa: {adv.get('contract_or_promise')}",
                      f"- source: `{adv.get('source')}`",
                      f"- sink: `{adv.get('sink')}`",
                      f"- guards: `{adv.get('guards')}`",
                      f"- controle: {adv.get('control')}",
                      f"- impacto: {adv.get('impact')}",
                      f"- duplicata: `{adv.get('duplicate')}`",
                      f"- evidência faltante: {'; '.join(adv.get('missing_evidence', []))}",
                      f"- tentativa de derrubar: {adv.get('refutation_attempt')}",
                      f"- decisão: {adv.get('decision')} · envio: {adv.get('send_decision')}"]
        lines += ["", f"**Veredito único: {r['verdict']}** — {r['reason']}", ""]
    v = send_verdict(inv)
    lines.append(f"**Veredito de envio: {v['decision']}**"
                 + (f" — bloqueios: {'; '.join(v['blockers'])}" if v["blockers"] else ""))
    lines.append("Nada foi enviado/publicado automaticamente. REPRODUCED local não dispensa "
                 "duplicata checada e impacto demonstrado antes de qualquer envio privado.")
    return redact("\n".join(lines))

"""Método Luna para pesquisa de segurança autorizada (OSPH 2.3).

Este módulo NÃO confirma vulnerabilidade por texto. Ele prioriza onde olhar,
lê contexto, ranqueia hipóteses com motivos explicáveis, planeja como
confirmar/derrubar, guarda feedback de treino local e executa PoC somente
local, em lab autorizado, com logs reais hasheados.

Estados continuam rígidos (evidence.model): REPRODUCED só com execução
registrada que falhou antes do patch; impacto confirmado só depois disso e
com decisão explícita da pesquisadora. Hipótese nunca vira confirmado por IA.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

from .core import paths
from .core.util import now_iso, sha256_bytes
from .evidence.model import INSUFFICIENT, RANK, EvidenceRecord
from .security.redact import redact

LUNA_METHOD = """MÉTODO LUNA — PESQUISA AUTORIZADA (obrigatório):
1. Regra do programa primeiro: escopo, tipo de recompensa, duplicata só paga o primeiro,
   divulgação privada. Sem regra conhecida, não afirmar elegibilidade.
2. Fronteira de confiança antes de varredura genérica: auth/autorização, isolamento
   (usuário/namespace/container), credencial, encryption, admission, kubelet/container,
   rede/policy, parser, desserialização, filesystem confinement.
3. Issue-first: issue de segurança aberta e SEM PR/commit/CVE/blog; se já existe PR ou
   reporte público, descartar como duplicado e registrar o motivo.
4. Promessa vs código: ler comentário/doc que promete comportamento e comparar com a
   função inteira, chamadores e testes vizinhos. Bug forte é promessa quebrada.
5. Source -> sink: provar de onde vem o dado não confiável e onde causa dano; parâmetro
   sem chamador provado é hipótese, não confirmação.
6. Impacto real: quem ganha o quê se falhar? Sem impacto de segurança demonstrável,
   descartar ou rebaixar com motivo arquivo:linha.
7. Teste no harness existente, patch mínimo de uma ideia, BEFORE FAIL / AFTER PASS só
   quando executado de verdade; senão NOT RUN com motivo.
8. Só afirmar 100% com PoC/logs reais locais/autorizados, comando, cwd, commit/versão,
   stdout/stderr, exit code e hash. Sem isso: NÃO ENVIAR.
9. Nunca inventar vulnerabilidade, CVE, duplicata, log, resultado ou severidade.
   Nunca enviar relatório, issue ou PR automaticamente."""

# ---------------------------------------------------------------- hotspots
HOT_TERMS: list[tuple[str, int, str]] = [
    ("auth", 18, "autenticação/autorização"), ("authoriz", 18, "autorização"),
    ("permission", 16, "permissões"), ("rbac", 18, "RBAC"), ("admission", 18, "admission"),
    ("credential", 18, "credencial"), ("secret", 14, "segredo"), ("token", 14, "token"),
    ("encrypt", 18, "encryption"), ("kms", 18, "KMS"), ("certificate", 12, "certificado"),
    ("tls", 12, "TLS"), ("kubelet", 18, "kubelet"), ("container", 14, "container"),
    ("namespace", 14, "isolamento de namespace"), ("isolation", 16, "isolamento"),
    ("sandbox", 14, "sandbox"), ("policy", 12, "policy"), ("network", 10, "rede"),
    ("parser", 14, "parser"), ("parse", 8, "parsing"), ("deserial", 16, "desserialização"),
    ("unmarshal", 14, "desserialização"), ("image", 10, "imagem"), ("pull", 10, "pull de imagem"),
    ("volume", 12, "volume"), ("mount", 12, "mount"), ("exec", 10, "execução"),
    ("session", 12, "sessão"), ("login", 12, "login"), ("password", 12, "senha"),
    ("upload", 12, "upload"), ("archive", 10, "arquivo compactado"), ("zip", 8, "zip"),
    ("path", 8, "caminho"), ("file", 6, "arquivo"), ("query", 8, "query"),
    ("deserialize", 16, "desserialização"), ("crypto", 14, "criptografia"),
    ("signature", 12, "assinatura"), ("verify", 10, "verificação"),
]
HOT_AREAS = {"trust_boundary": 16, "access_control": 18, "authentication": 18,
             "authorization": 18, "credentials": 18, "container_security": 16,
             "namespace_isolation": 16, "user_isolation": 16, "memory_safety": 12,
             "input_validation": 10, "file_integrity": 12, "race_condition": 10, "toctou": 10}
NON_PROD = ("/examples/", "/example/", "/docs/", "/doc/", "/samples/", "/sample/",
            "/benchmarks/", "/bench/", "/demo/", "/demos/", "/testdata/", "/fixtures/",
            "/fixture/", "/.github/", "/workflows/", "/.gitlab/", "/ci/", "/scripts/",
            "/tools/", "/contrib/", "/artwork/", "/tests/", "/test/", "/testing/",
            "/e2e/", "/integration_tests/", "/__tests__/", "/spec/", "/specs/")

# Arquivos de CI/manutenção nunca são código de produção do produto, mesmo
# quando o comentário contém palavras de segurança ("only", "never", "allow").
_CI_FILES = {"jenkinsfile", ".gitlab-ci.yml", ".gitlab-ci.yaml", "azure-pipelines.yml",
             "azure-pipelines.yaml", ".travis.yml", "appveyor.yml", "bitbucket-pipelines.yml",
             "lock.yaml", "lock.yml", "stale.yaml", "stale.yml"}


def classify_path(rel: str = "") -> tuple[bool, str]:
    """(é_produção, motivo). Padrão 2.1: CI/teste/exemplo/docs/fixture fora do topo.

    Só volta a ser produção com pedido explícito da pesquisadora
    (constraints include_nonproduction), tratado fora daqui.
    """
    p = "/" + str(rel or "").replace("\\", "/").lower().lstrip("/")
    name = p.rsplit("/", 1)[-1]
    if "/.github/" in p or "/workflows/" in p or name in _CI_FILES or \
            re.search(r"/\.github/workflows?/", p) or name.startswith(".gitlab-ci"):
        return False, "CI/workflow (.github/workflows ou equivalente): automação do repositório, não código de produção"
    if re.search(r"(^|/)(tests?|testing|e2e|__tests__|specs?)/", p) or \
            re.search(r"(^|/)(test_[^/]+|[^/]+_test\.[^/]+|[^/]+\.(test|spec)\.[^/]+|conftest\.py)$", p):
        return False, "arquivo de teste: exerce a API de propósito, não é superfície de produção"
    for d, label in (("/examples/", "exemplo"), ("/example/", "exemplo"), ("/samples/", "exemplo"),
                     ("/sample/", "exemplo"), ("/docs/", "documentação"), ("/doc/", "documentação"),
                     ("/fixtures/", "fixture"), ("/fixture/", "fixture"), ("/testdata/", "testdata"),
                     ("/benchmarks/", "benchmark"), ("/bench/", "benchmark"), ("/demo/", "demo"),
                     ("/demos/", "demo"), ("/scripts/", "script de manutenção"),
                     ("/tools/", "ferramenta de manutenção"), ("/contrib/", "contrib"),
                     ("/ci/", "CI")):
        if d in p:
            return False, f"fora de produção: {label} ({d.strip('/')}/)"
    if name in ("makefile", "dockerfile") or name.endswith((".md", ".rst", ".txt")):
        return False, "arquivo de build/documentação, não código de produção executável do produto"
    return True, "código de produção"


def is_production(rel: str = "") -> bool:
    return classify_path(rel)[0]


# Sinônimos contam UMA vez (2.1): auth+autorização+RBAC não é +18+18+18.
_HOT_GROUPS = [
    (("auth", "authoriz", "permission", "rbac", "admission", "login", "session"), "autenticação/autorização"),
    (("credential", "secret", "token", "password"), "credencial/segredo"),
    (("encrypt", "kms", "crypto", "certificate", "tls", "signature", "verify"), "criptografia/KMS"),
    (("kubelet", "container", "namespace", "isolation", "sandbox"), "isolamento/container"),
    (("parser", "parse", "deserial", "deserialize", "unmarshal"), "parser/desserialização"),
    (("policy", "network"), "rede/policy"), (("volume", "mount", "path", "file", "upload", "archive", "zip"),
     "filesystem/upload"), (("image", "pull"), "imagem"), (("exec", "query"), "execução/query"),
]


def hotspot_score(rel: str = "", function: str = "", category: str = "", area: str = "",
                  text: str = "") -> tuple[int, list[str]]:
    # category/CWE genérico NÃO entra: "authorization"/CWE-862 não infla score.
    hay = f"{rel} {function} {area} {text}".lower().replace("\\", "/")
    score, reasons = 0, []
    term_pts = {t: p for t, p, _ in HOT_TERMS}
    for terms, label in _HOT_GROUPS:
        hits = [term_pts[t] for t in terms if t in hay and t in term_pts]
        if hits:
            pts = max(hits)  # só o maior do grupo, sem dupla contagem de sinônimo
            score += pts
            reasons.append(f"+{pts} área quente: {label} (sinônimos contam uma vez)")
    if area in HOT_AREAS and score == 0:
        score += HOT_AREAS[area]
        reasons.append(f"+{HOT_AREAS[area]} fronteira: {area}")
    elif area in HOT_AREAS:
        reasons.append(f"+0 fronteira {area} já contada na área quente (sem dupla contagem)")
    if score > 25:
        reasons.append(f"teto de área quente 25 (bruto {score}: áreas sobrepostas não somam sem limite)")
        score = 25
    prod, why = classify_path(rel) if rel else (True, "")
    if rel and not prod:
        score -= 60
        reasons.append(f"-60 fora de produção: {why}")
    return score, reasons


# ---------------------------------------------------------------- context
PROMISE_RX = re.compile(
    r"(?i)\b(must|only|never|always|up to|at most|expires?|expir|disabled|revok|"
    r"allow(s|ed)? (only|writes|reads)|do not|should not|garant|somente|nunca|sempre|"
    r"no máximo|expira|desabilit|revog|permit\w* apenas|não deve|deve parar)\b")
# 2.1: promessa precisa ser DE SEGURANÇA (fronteira nomeada), não comentário
# qualquer com "only/permite/continua". Ex.: _reloader, multipart, http, serving
# geravam CWE-862 genérico a partir de comentário comum.
SECURITY_PROMISE_RX = re.compile(
    r"(?i)(expir|revok|desabilit|disabled|credential|credencial|secret|token|auth|"
    r"permission|permiss|isolat|namespace|tenant|encrypt|kms|dek|kek|certificate|"
    r"assinatura|signature|verify|verific|confin|traversal|boundary|fronteira|"
    r"only up to|up to \d|at most|no máximo|never (allow|permit|write|read|accept)|"
    r"nunca (permit|aceit|escrev)|somente (se|quando|com)|only (if|when|with|after|before))")
# Divergência REAL: código que estende/renova/ignora a fronteira. "allow",
# "continue", "retry", "permite" sozinhos NÃO são divergência.
CONTRADICTION_RX = re.compile(
    r"(?i)(extend\w*(expiration|expiry|dek|token|session|valid)|refresh\w*(token|dek|credential|session)|"
    r"renew\w*|rotate\w*on|estend\w*(expira|valid)|renov\w*(token|credencial|sess)|"
    r"ignor\w*(auth|permission|verific|expir|revog|valid)|bypass|skip\w*(auth|verific|valid|permission)|"
    r"fallback.{0,30}(allow|permit|accept)|allow\w*.{0,30}(after|despite|even if|expired|revoked)|"
    r"permit\w*.{0,30}(apos|depois|mesmo|expirad|revogad))")
GUARD_RX = re.compile(
    r"(?i)\b(validate|sanitize|authorize|permission|check.*(auth|perm|owner|tenant)|"
    r"filepath\.clean|securejoin|resolve\(\)|startswith\(.*base|is_relative_to|"
    r"escape|encode|parameteriz|prepared|allowlist|whitelist|verify|validar|autorizar)\b")
FUNC_RX = {
    "Go": re.compile(r"^func\s+(?:\([^)]*\)\s*)?(\w+)"),
    "Rust": re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)"),
    "Java": re.compile(r"^\s*(?:public|private|protected|static|final|\s)+[\w<>,\[\] ]+\s+(\w+)\s*\("),
    "JavaScript": re.compile(r"(?:function\s+(\w+)|(\w+)\s*[:=]\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>))"),
    "TypeScript": re.compile(r"(?:function\s+(\w+)|(\w+)\s*[:=]\s*(?:async\s*)?(?:function|\([^)]*\)\s*=>))"),
    "C": re.compile(r"^[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;]*\)\s*\{?\s*$"),
    "C++": re.compile(r"^[A-Za-z_][\w:\s\*&<>]*?\b([\w:~]+)\s*\([^;]*\)\s*(?:const)?\s*\{?\s*$"),
}


def function_bounds(lang: str, lines: list[str], line_no: int) -> tuple[int, int, str]:
    """1-based inclusive bounds of enclosing function (heuristic, documented)."""
    if not lines:
        return (1, 0, "")
    line_no = max(1, min(line_no, len(lines)))
    if lang == "Python":
        start, name, indent = line_no, "", None
        for i in range(line_no - 1, -1, -1):
            m = re.match(r"^(\s*)(?:async\s+)?def\s+(\w+)", lines[i])
            if m:
                start, name, indent = i + 1, m.group(2), len(m.group(1))
                break
        if indent is None:
            return (max(1, line_no - 20), min(len(lines), line_no + 20), "")
        end = len(lines)
        for i in range(start, len(lines)):
            s = lines[i]
            if s.strip() and (len(s) - len(s.lstrip())) <= indent and not s.lstrip().startswith(("@", "#")):
                end = i
                break
        return (start, end, name)
    rx = FUNC_RX.get(lang)
    start, name = None, ""
    if rx:
        for i in range(line_no - 1, max(-1, line_no - 600), -1):
            m = rx.search(lines[i])
            if m:
                start = i + 1
                name = next((g for g in m.groups() if g), "")
                break
    if start is None:
        return (max(1, line_no - 30), min(len(lines), line_no + 30), "")
    depth, seen, end = 0, False, min(len(lines), start + 600)
    for i in range(start - 1, min(len(lines), start + 600)):
        depth += lines[i].count("{") - lines[i].count("}")
        if "{" in lines[i]:
            seen = True
        if seen and depth <= 0 and i + 1 >= line_no:
            end = i + 1
            break
    return (start, end, name)


def extract_context(rel: str, lang: str, lines: list[str], line_no: int,
                    function: str = "") -> dict:
    start, end, name = function_bounds(lang, lines, line_no)
    name = function or name
    lo = max(1, start - 12)
    comments, promises = [], []
    for i in range(lo, min(end, line_no + 5) + 1):
        s = lines[i - 1].strip()
        if s.startswith(("//", "#", "*", "/*")) and len(s) > 3:
            item = {"file": rel, "line": i, "code": redact(s[:240])}
            comments.append(item)
            if PROMISE_RX.search(s) and SECURITY_PROMISE_RX.search(s):
                promises.append(item)
    contradictions, guards = [], []
    for i in range(start, end + 1):
        s = lines[i - 1]
        if promises and CONTRADICTION_RX.search(s) and not s.strip().startswith(("//", "#", "*")):
            contradictions.append({"file": rel, "line": i, "code": redact(s.strip()[:240])})
        if GUARD_RX.search(s):
            guards.append({"file": rel, "line": i, "code": redact(s.strip()[:240])})
    callers = []
    if name and len(name) > 2:
        pat = re.compile(rf"\b{re.escape(name)}\s*\(")
        for i, s in enumerate(lines, 1):
            if i != start and pat.search(s) and not (start <= i <= end):
                callers.append({"file": rel, "line": i, "code": redact(s.strip()[:240])})
                if len(callers) >= 8:
                    break
    excerpt = [{"line": i, "code": redact(lines[i - 1].rstrip()[:240])}
               for i in range(max(start, line_no - 8), min(end, line_no + 8) + 1)]
    return {"function": name, "function_start": start, "function_end": end,
            "comments": comments[:10], "promises": promises[:6],
            "promise_vs_code": bool(promises and contradictions),
            "contradictions": contradictions[:6], "guards": guards[:8],
            "callers_same_file": callers, "callers": [], "neighbor_tests": [],
            "excerpt": excerpt,
            "method_note": "contexto heurístico: função inteira por chaves/indentação, "
                           "comentários acima, chamadores no arquivo; não é call graph completo"}


# ---------------------------------------------------------------- flow (non-Python)
SOURCE_RX = re.compile(
    r"(?i)\b(req|request|params?|query|body|headers?|cookies?|form|multipart|argv|"
    r"os\.args|env|getenv|user_?input|untrusted|input|readall|io\.readall|scanner|"
    r"ctx\.param|path_?param|filename|file_?name|upload)\b")
SINKS: list[tuple[str, str, str, re.Pattern]] = [
    ("command-injection", "CWE-78", "trust_boundary",
     re.compile(r"(exec\.command|command::new|runtime\.getruntime\(\)\.exec|processbuilder|"
                r"child_process|\bexecsync\s*\(|\bsystem\s*\(|\bpopen\s*\(|process\.start)", re.I)),
    ("path-traversal", "CWE-22", "namespace_isolation",
     re.compile(r"(os\.(open|readfile|writefile|create)|filepath\.join|sendfile|readfile|"
                r"createreadstream|new file\s*\(|fopen\s*\(|fs::read|file::open)", re.I)),
    ("sql-injection", "CWE-89", "input_validation",
     re.compile(r"(\.(query|exec|queryrow|execute|executequery)\s*\(|sqlcommand|rawquery)", re.I)),
    ("deserialization", "CWE-502", "trust_boundary",
     re.compile(r"(objectinputstream|readobject|unmarshal|serde_json::from|bincode::deserialize|"
                r"xmldecoder|binaryformatter|gob\.newdecoder)", re.I)),
    ("code-execution", "CWE-95", "input_validation",
     re.compile(r"(?<![\w.])(eval|function)\s*\(|scriptengine|classloader\.defineclass", re.I)),
    ("xss", "CWE-79", "input_validation",
     re.compile(r"(\.innerhtml\s*=|dangerouslysetinnerhtml|document\.write\s*\()", re.I)),
    ("ssrf", "CWE-918", "trust_boundary",
     re.compile(r"(http\.get|http\.post|fetch\s*\(|axios\.|urlconnection|reqwest::get)", re.I)),
]
ASSIGN_RX = re.compile(r"(?:^|[{\s])(?:let\s+mut\s+|let\s+|var\s+|const\s+|final\s+)?"
                       r"\*?\s*([A-Za-z_]\w*)\s*(?::[^=;]+)?(?::=|=)\s*([^;]+)$")


def flow_intrafile(lang: str, lines: list[str], rel: str) -> list[dict]:
    """Heuristic intra-file source->sink for Go/JS/TS/Rust/Java/C/C++.

    Tracks simple assignments of source/tainted variables inside a function.
    Documented limitation: no inter-procedural call graph, no alias analysis.
    A match is STATIC_SUPPORTED only when a named source reaches the sink in
    the same function; otherwise it stays HYPOTHESIS.
    """
    if lang not in ("Go", "JavaScript", "TypeScript", "Rust", "Java", "C", "C++", "Kotlin", "C#"):
        return []
    out, tainted, cur_start = [], {}, -1
    statements = []
    for idx, raw in enumerate(lines, 1):
        for part in raw.split(";"):
            statements.append((idx, part))
    for idx, raw in statements:
        s = raw.strip()
        if not s or s.startswith(("//", "#", "*", "/*")):
            continue
        start, _end, fname = function_bounds(lang, lines, idx)
        if start != cur_start:
            cur_start, tainted = start, {}
        for cat, cwe, area, sink_rx in SINKS:
            if not sink_rx.search(s):
                continue
            used = [v for v in tainted if re.search(rf"\b{re.escape(v)}\b", s)]
            direct = bool(SOURCE_RX.search(s))
            if not used and not direct:
                continue
            flow = []
            if used:
                flow.append(tainted[used[0]])
            flow.append({"file": rel, "line": idx, "code": redact(s[:240]), "role": "sink"})
            if direct and not used:
                flow.insert(0, {"file": rel, "line": idx, "code": redact(s[:240]), "role": "source"})
            out.append({
                "title": f"Fluxo heurístico fonte→sink ({cat}) em {lang}",
                "category": cat, "cwe": cwe, "file": rel, "line": idx,
                "snippet": redact(s[:240]), "language": lang,
                "rule_id": f"{lang.lower()}.flow", "security_area": area,
                "function": fname, "confidence": "medium" if used else "low",
                "state": "STATIC_SUPPORTED" if used else "HYPOTHESIS", "flow": flow,
                "potential_impact": "Dado de fonte nomeada alcança sink no mesmo arquivo/função "
                                    "(heurística intra-arquivo); alcançabilidade externa e impacto "
                                    "ainda não demonstrados.",
                "preconditions": ["Fonte é controlável por ator menos privilegiado (a provar)",
                                  "Sem validação/confinamento eficaz no caminho (a provar)"],
            })
            break
        m = ASSIGN_RX.search(s)
        if m:
            var, expr = m.group(1), m.group(2)
            src_tainted = [v for v in tainted if re.search(rf"\b{re.escape(v)}\b", expr)]
            if SOURCE_RX.search(expr) or src_tainted:
                origin = tainted[src_tainted[0]] if src_tainted else {
                    "file": rel, "line": idx, "code": redact(s[:240]), "role": "source"}
                tainted[var] = origin
            elif var in tainted and GUARD_RX.search(expr):
                del tainted[var]
    # de-dup by line+category
    seen, uniq = set(), []
    for f in out:
        k = (f["line"], f["category"])
        if k not in seen:
            seen.add(k); uniq.append(f)
    return uniq[:200]


def promise_findings(lang: str, lines: list[str], rel: str) -> list[dict]:
    """Promessa DE SEGURANÇA vs divergência real (padrão KMSv2), 2.1 exigente.

    Exige: produção + comentário com fronteira de segurança nomeada + código
    na mesma função que estende/renova/ignora essa fronteira. Comentário com
    permite/continua/only genérico não gera achado.
    """
    if not is_production(rel):
        return []
    out = []
    for i, raw in enumerate(lines, 1):
        s = raw.strip()
        if not (s.startswith(("//", "#", "*", "/*")) and PROMISE_RX.search(s)
                and SECURITY_PROMISE_RX.search(s)):
            continue
        # A contradição pode estar algumas funções depois da promessa; a
        # definição da função seguinte não é contradição. Procura a primeira
        # chamada/uso real numa janela limitada e atribui à função dela.
        ctx = c = None
        for j in range(i + 1, min(len(lines), i + 120) + 1):
            code = lines[j - 1]
            if code.strip().startswith(("//", "#", "*", "/*")):
                continue
            if re.match(r"(async\s+)?(def|func|function)\s+\w+", code.strip()):
                continue
            if CONTRADICTION_RX.search(code):
                cand = extract_context(rel, lang, lines, j)
                if cand["contradictions"]:
                    ctx, c = cand, cand["contradictions"][0]
                    break
        if not ctx or not c:
            continue
        auth_promise = bool(re.search(r"(?i)(auth|permission|permiss|credential|credencial)", s))
        out.append({
            "title": "Promessa de segurança em comentário vs código que estende/ignora a fronteira",
            # CWE/categoria genéricos não inflam score (2.1)
            "category": "promise-vs-code",
            "cwe": "CWE-862" if auth_promise else "CWE-693",
            "file": rel, "line": c["line"],
            "snippet": c["code"], "language": lang, "rule_id": "method.promise_vs_code",
            "security_area": "trust_boundary", "function": ctx["function"],
            "confidence": "medium", "state": "HYPOTHESIS",
            "flow": [{"file": rel, "line": i, "code": redact(s[:240]), "role": "promise"},
                     {"file": rel, "line": c["line"], "code": c["code"], "role": "contradiction"}],
            "potential_impact": "Se a promessa é a fronteira (expiração/revogação/limite), o código "
                                "que estende/permite pode manter operação após o limite; impacto a provar "
                                "com teste local.",
            "preconditions": ["Comentário descreve comportamento exigido, não apenas intenção",
                              "Caminho é alcançável na configuração real"],
        })
        if len(out) >= 50:
            break
    return out


# ---------------------------------------------------------------- training memory
GOLD_EXAMPLES = [
    {"kind": "gold", "pattern": "promessa_vs_codigo", "area": "encryption/kms",
     "lesson": "Kubernetes KMSv2: comentário prometia parar após expiração, código estendia "
               "a cada retry. Sinal forte = promessa + extensão/refresh no mesmo fluxo."},
    {"kind": "gold", "pattern": "credencial_isolamento", "area": "kubelet/image-pull",
     "lesson": "Kubernetes image pull: verificação de credencial/isolamento entre workloads; "
               "fronteira de confiança vale mais que padrão genérico."},
]
DISCARD_EXAMPLES = [
    {"kind": "discard", "pattern": "duplicado", "lesson": "Issue/PR/CVE/blog já público = descartar, não reenviar."},
    {"kind": "discard", "pattern": "medio_condicional", "lesson": "Médio condicional não vira crítico/P1 por vontade; "
     "exige pré-condição rara + clique/CSP etc. = registrar como médio e não inflar."},
    {"kind": "discard", "pattern": "documentado", "lesson": "Comportamento documentado/por design = descartar com citação."},
    {"kind": "discard", "pattern": "sem_impacto", "lesson": "Bug funcional sem ganho de segurança = descartar."},
    {"kind": "discard", "pattern": "devcert_developer_path",
     "lesson": "make_ssl_devcert/base_path: caminho local de certificado de desenvolvimento "
               "escolhido pelo desenvolvedor; descartar sem fonte remota provada."},
    {"kind": "discard", "pattern": "test_builder_add_file",
     "lesson": "FileMultiDict.add_file em builder/cliente de teste: arquivo local passado pelo "
               "desenvolvedor/teste; descartar sem chamador de produção/remoto."},
    {"kind": "discard", "pattern": "save_dst_application",
     "lesson": "FileStorage.save(dst): destino escolhido pela aplicação, com contrato "
               "secure_filename para caminho não confiável; nome do upload não é o destino."},
]


def training_path() -> Path:
    return paths.sub("training") / "feedback.jsonl"


def record_feedback(verdict: str, *, category: str = "", area: str = "", rule_id: str = "",
                    file: str = "", note: str = "", pattern: str = "",
                    path: Path | None = None) -> dict:
    rec = {"ts": now_iso(), "verdict": verdict.strip().lower(), "category": category,
           "area": area, "rule_id": rule_id, "file": file, "pattern": pattern,
           "note": redact(note)[:500]}
    p = Path(path) if path else training_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def load_feedback(path: Path | None = None) -> list[dict]:
    p = Path(path) if path else training_path()
    if not p.is_file():
        return []
    out = []
    for line in p.read_text(errors="ignore").splitlines()[-1000:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out



_REMOTE_TEXT_RX = re.compile(
    r"(?i)(request\.|request\[|args\.get|form\.get|files\.get|headers\.get|"
    r"cookies\.get|query_params|path_params|uploaded|upload\.filename|file\.filename|"
    r"member\.filename|archive.*member|zip.*member|tar.*member)")


def semantic_discard_pattern(f) -> str:
    """Padrão por design conhecido (2.3), só sem fonte remota no fluxo/contexto."""
    fn = (getattr(f, "function", "") or "").lower()
    file = (getattr(f, "file", "") or "").lower()
    snippet = (getattr(f, "snippet", "") or "").lower()
    ctx = getattr(f, "context", {}) or {}
    remote_text = " ".join(str(x.get("code", "")) for x in (getattr(f, "flow", None) or []))
    remote_text += " " + " ".join(str(c.get("code", "")) for c in
                                  (ctx.get("callers") or []) if isinstance(c, dict))
    if _REMOTE_TEXT_RX.search(remote_text):
        return ""  # variante remota nunca é escondida pelo aprendizado
    if "devcert" in fn:
        return "devcert_developer_path"
    if fn == "save" and ("open(dst" in snippet or "open(destination" in snippet):
        return "save_dst_application"
    if fn == "add_file" and ("file_storage" in file or "environbuilder" in file):
        callers = [c for c in (ctx.get("callers") or []) if isinstance(c, dict)]
        prod = [c for c in callers if c.get("purpose") == "produção"]
        # sem contexto de chamador, não esconde: reprodução decide com código local
        if callers and not prod:
            return "test_builder_add_file"
        if "test_builder_add_file" in str(getattr(f, "discard_reason", "")):
            return "test_builder_add_file"
    return ""

def training_adjustment(f, records: list[dict]) -> tuple[int, list[str]]:
    adj, reasons = 0, []
    pattern = semantic_discard_pattern(f)
    if pattern:
        adj -= 25
        reasons.append(f"-25 treino 2.3: padrão por design {pattern} sem fonte remota")
    for r in records:
        match = ((pattern and r.get("pattern") == pattern) or
                 (r.get("rule_id") and r["rule_id"] == getattr(f, "rule_id", "")) or
                 (r.get("category") and r["category"] == getattr(f, "category", "")) or
                 (r.get("area") and r["area"] == getattr(f, "security_area", "")))
        if not match:
            continue
        v = r.get("verdict", "")
        if v in ("acerto", "gold", "confirmado"):
            adj += 6; reasons.append("+6 treino: padrão já acertado pela pesquisadora")
        elif v in ("erro", "falso_positivo", "duplicado", "documentado", "medio",
                   "sem_impacto", "por_design"):
            adj -= 10; reasons.append(f"-10 treino: correção anterior ({v}) neste padrão")
    if getattr(f, "rule_id", "") == "method.promise_vs_code" and is_production(getattr(f, "file", "")):
        adj += 8; reasons.append("+8 exemplo ouro: promessa vs código em produção (padrão KMSv2)")
    return max(-30, min(30, adj)), reasons[:4]


def training_prompt(records: list[dict] | None = None) -> str:
    lines = ["TREINO (exemplos ouro/descartes, sem dados pessoais):"]
    lines += [f"- OURO {g['pattern']}: {g['lesson']}" for g in GOLD_EXAMPLES]
    lines += [f"- DESCARTE {d['pattern']}: {d['lesson']}" for d in DISCARD_EXAMPLES]
    for r in (records or [])[-10:]:
        lines.append(f"- FEEDBACK {r.get('verdict')} {r.get('category')}/{r.get('area')}: {r.get('note', '')}")
    return "\n".join(lines)


# ---------------------------------------------------------------- ranking / reviewer plan
def investigation_plan(f) -> dict:
    ctx = getattr(f, "context", {}) or {}
    questions = [
        "Quem controla a fonte (ator, privilégio, configuração) e por qual chamador real?",
        "Existe validação/autorização/confinamento eficaz entre fonte e sink?",
        "O comportamento é documentado/por design ou já tem issue/PR/CVE público?",
        "Qual teste local no harness existente falha antes e passa depois do patch mínimo?",
    ]
    if ctx.get("promises"):
        questions.insert(0, "A promessa no comentário é requisito de segurança ou só intenção?")
    if not getattr(f, "flow", None):
        questions.insert(0, "Qual é o source->sink completo, arquivo:linha a arquivo:linha?")
    return {
        "questions": questions,
        "confirm": ["Ler função inteira + chamadores + testes vizinhos",
                    "Checar duplicata (git local; GitHub/GHSA/OSV/NVD só com autorização de rede)",
                    "Escrever teste de regressão local sintético no harness existente",
                    "Rodar PoC local autorizada (osph poc) e guardar comando/cwd/commit/logs/hash",
                    "Patch mínimo de uma ideia e BEFORE FAIL / AFTER PASS executados"],
        "refute": ["Procurar guard/validação que bloqueia o caminho",
                   "Procurar documentação de comportamento intencional",
                   "Procurar PR/commit/CVE que já corrige ou já relatou",
                   "Se o teste local não viola a propriedade, rebaixar com motivo"],
        "missing_evidence": missing_evidence(f),
        "adversarial": {
            "contract_or_promise": "promessa/contrato documentado vs código real",
            "source": "fonte e quem controla (remoto vs aplicação/desenvolvedor/teste)",
            "guard": "guard/validação entre source e sink, com citação",
            "sink": "sink arquivo:linha validado",
            "control": "controle provado no chamador/fluxo, nunca presumido",
            "impact": "ganho real do atacante, demonstrado",
            "duplicate": "issue/PR/CVE/GHSA/blog público descarta",
            "missing_evidence": missing_evidence(f),
            "decision": "enviar só com REPRODUCED + duplicata checada + impacto; senão NÃO ENVIAR",
        },
    }


def missing_evidence(f) -> list[str]:
    miss = []
    if not getattr(f, "flow", None):
        miss.append("fluxo source->sink completo")
    if RANK.get(getattr(f, "state", ""), 0) < RANK["REPRODUCED"]:
        miss.append("PoC/teste local executado com log real (REPRODUCED)")
    if getattr(f, "demonstrated_impact", INSUFFICIENT) in ("", INSUFFICIENT):
        miss.append("impacto de segurança demonstrado")
    return miss


def score_finding(f, duplicates: dict | None = None, records: list[dict] | None = None) -> int:
    score, reasons = 0, []
    hot, hot_reasons = hotspot_score(f.file, f.function, f.category, f.security_area)
    score += max(-30, min(45, hot)); reasons += hot_reasons[:5]
    conf = {"high": 15, "medium": 10, "low": 4}.get(f.confidence, 0)
    score += conf; reasons.append(f"+{conf} confiança do sinal estático ({f.confidence})")
    if f.flow:
        pts = 18 if len(f.flow) >= 2 else 8
        score += pts; reasons.append(f"+{pts} fluxo source->sink registrado ({len(f.flow)} passos)")
    ctx = getattr(f, "context", {}) or {}
    if ctx.get("promise_vs_code"):
        score += 20; reasons.append("+20 promessa vs código no contexto")
    if ctx.get("callers") or ctx.get("callers_same_file"):
        score += 8; reasons.append("+8 chamador(es) localizado(s)")
    if ctx.get("neighbor_tests"):
        score += 6; reasons.append("+6 teste vizinho localizado (harness para regressão)")
    if ctx.get("guards"):
        score -= 10; reasons.append("-10 guard/validação próximo (precisa provar que não bloqueia)")
    state_pts = {"STATIC_SUPPORTED": 10, "REPRODUCED": 35, "SECURITY_IMPACT_CONFIRMED": 45,
                 "PATCH_CREATED": 40, "PATCH_VALIDATED": 55, "FALSE_POSITIVE": -80,
                 "INSUFFICIENT_EVIDENCE": -30}.get(f.state, 0)
    if state_pts:
        score += state_pts; reasons.append(f"{state_pts:+d} estado de evidência {f.state}")
    dup = duplicates or {}
    if dup.get("strong_matches"):
        score -= 40; reasons.append("-40 duplicata forte na pesquisa registrada")
    elif dup.get("sources_ran"):
        score += 8; reasons.append("+8 duplicata pesquisada sem match forte registrado")
    adj, adj_reasons = training_adjustment(f, records or [])
    score += adj; reasons += adj_reasons
    # Triagem IA por design/documentado/sem impacto rebaixa forte (2.1):
    # a própria IA já disse que não é risco — não pode ficar no topo com 100.
    ai = (getattr(f, "reviewer", {}) or {}).get("ai_triage") or {}
    ai_text = f"{ai.get('verdict', '')} {ai.get('motivo', '')}".lower()
    ai_discard = ai.get("verdict") in ("por_design", "provavel_falso_positivo") or bool(re.search(
        r"(por design|comportamento (intencional|documentado|esperado)|documentado|"
        r"sem (risco|impacto)|não (é|representa) (risco|vulnerabilidade)|falso positivo)", ai_text))
    if ai_discard and RANK.get(f.state, 0) < RANK["REPRODUCED"]:
        score -= 60
        reasons.append(f"-60 triagem IA: {ai.get('verdict') or 'por design/documentado'}"
                       f" — {(ai.get('motivo') or 'sem impacto')[:120]}")
        f.discard_reason = f"triagem IA {ai.get('verdict') or 'por design'}: {ai.get('motivo', '')}"[:300]
    # --- teto por evidência (2.1): score alto exige produção+área quente+fluxo+impacto
    prod, why_not = classify_path(f.file)
    roles = {str(s.get("role", "")) for s in (f.flow or []) if isinstance(s, dict)}
    has_flow = bool(roles & {"source", "sink"}) and len(f.flow or []) >= 2
    promise_only = (f.rule_id == "method.promise_vs_code" or roles <= {"promise", "contradiction", ""}) \
        and not has_flow
    reproduced = RANK.get(f.state, 0) >= RANK["REPRODUCED"]
    cap, cap_reason = 100, ""
    semantic_pattern = semantic_discard_pattern(f)
    if not prod:
        cap, cap_reason = 15, f"teto 15: {why_not}"
        f.discard_reason = why_not
    elif semantic_pattern and not reproduced:
        cap, cap_reason = 20, (f"teto 20: padrão por design {semantic_pattern} "
                               "sem fonte remota sai do topo (treino 2.3)")
        if not getattr(f, "discard_reason", ""):
            f.discard_reason = f"por design ({semantic_pattern}): controle desenvolvedor/teste/aplicação"
    elif ai_discard and not reproduced:
        cap, cap_reason = 20, "teto 20: triagem IA por design/documentado/sem impacto sai do topo"
    elif promise_only and not reproduced:
        cap, cap_reason = 40, "teto 40: promessa-vs-código isolada, sem fluxo source->sink provado"
    elif not has_flow and not reproduced:
        cap, cap_reason = 55, "teto 55: sem fluxo source->sink registrado"
    elif not reproduced:
        hot_pts = max(0, hot)
        has_context = bool(ctx.get("callers") or ctx.get("callers_same_file")
                           or ctx.get("neighbor_tests") or ctx.get("promise_vs_code"))
        impact = bool(str(getattr(f, "potential_impact", "") or "").strip())
        if not (hot_pts >= 10 and has_context and impact):
            cap, cap_reason = 69, ("teto 69: score alto exige produção + área quente + fluxo "
                                   "source->sink + contexto (chamador/teste) + impacto plausível")
    if score > cap:
        reasons.append(cap_reason)
    f.score = max(0, min(cap, score))
    f.score_reasons = reasons
    plan = investigation_plan(f)
    f.investigation_plan = plan
    f.next_steps = plan["confirm"][:3] if f.state not in ("FALSE_POSITIVE",) else \
        ["Descartado: registrar motivo e não enviar."]
    return f.score


def _rank_key(f):
    return (1 if is_production(f.file) else 0, RANK.get(f.state, 0), getattr(f, "score", 0))


def apply_ranking(inv, records: list[dict] | None = None) -> list:
    """Ranking principal: SÓ produção (2.1). Ruído fica em noise_findings()."""
    recs = load_feedback() if records is None else records
    for f in inv.findings:
        score_finding(f, inv.duplicates or None, recs)
    inv.stats["training_records"] = len(recs)
    ranked = sorted([f for f in inv.findings
                     if f.state != "FALSE_POSITIVE" and is_production(f.file)
                     and not _ai_discarded(f) and not _semantic_discarded(f)],
                    key=_rank_key, reverse=True)
    inv.stats["ranked"] = len(ranked)
    inv.stats["noise_nonproduction"] = len(noise_findings(inv))
    return ranked


def _semantic_discarded(f) -> bool:
    return (RANK.get(getattr(f, "state", ""), 0) < RANK["REPRODUCED"]
            and bool(semantic_discard_pattern(f)))


def _ai_discarded(f) -> bool:
    ai = (getattr(f, "reviewer", {}) or {}).get("ai_triage") or {}
    txt = f"{ai.get('verdict', '')} {ai.get('motivo', '')}".lower()
    return RANK.get(getattr(f, "state", ""), 0) < RANK["REPRODUCED"] and (
        ai.get("verdict") in ("por_design", "provavel_falso_positivo") or bool(re.search(
            r"(por design|comportamento (intencional|documentado|esperado)|documentado|"
            r"sem (risco|impacto)|não (é|representa) (risco|vulnerabilidade)|falso positivo)", txt)))


def noise_findings(inv) -> list:
    """Descartados/ruído: fora de produção OU triagem IA por design — nunca topo."""
    out = []
    for f in inv.findings:
        prod, why = classify_path(f.file)
        if f.state == "FALSE_POSITIVE":
            continue
        if not prod:
            f.discard_reason = getattr(f, "discard_reason", "") or why
            out.append(f)
        elif _ai_discarded(f) or _semantic_discarded(f):
            if not getattr(f, "discard_reason", ""):
                if _semantic_discarded(f):
                    f.discard_reason = f"por design ({semantic_discard_pattern(f)})"
                else:
                    ai = (f.reviewer or {}).get("ai_triage") or {}
                    f.discard_reason = f"triagem IA {ai.get('verdict')}: {ai.get('motivo', '')}"[:300]
            out.append(f)
    return sorted(out, key=lambda f: getattr(f, "score", 0), reverse=True)


def top_hypotheses(inv, limit: int | None = None) -> list:
    """Até N hipóteses de produção (padrão 3). Forte = score>=45 ou reproduzida.

    Sem hipótese forte, devolve [] para o relatório dizer isso com motivos,
    em vez de promover ruído ao topo.
    """
    n = 3 if limit is None else max(0, int(limit))
    ranked = apply_ranking(inv)

    def _strong(f):
        if RANK.get(f.state, 0) >= RANK["REPRODUCED"]:
            return True
        roles = {str(s.get("role", "")) for s in (f.flow or []) if isinstance(s, dict)}
        has_flow = bool(roles & {"source", "sink"})
        # promessa isolada (teto 40) nunca é forte sem fluxo/reprodução
        return getattr(f, "score", 0) >= 40 and has_flow

    return [f for f in ranked if _strong(f)][:n]


def freeze_displayed(inv, findings) -> list[dict]:
    """Congela Hipótese 1/2/3 exibidas (2.2): referência estável na sessão.

    Depois de exibidas, reproduzir "hipótese 3" NUNCA troca o item porque o
    ranking mudou (falha werkzeug: H3 serving.py:745 virou file_storage.py:185).
    """
    shown = [{"slot": i, "id": f.id, "file": f.file, "line": f.line,
              "title": f.title, "cwe": f.cwe} for i, f in enumerate(findings, 1)]
    if shown:
        inv.stats["displayed_hypotheses"] = shown
    return shown


def displayed_hypotheses(inv) -> list[dict]:
    return list((inv.stats or {}).get("displayed_hypotheses") or [])


def verdict(inv, f=None) -> dict:
    """Veredito enviar/não enviar. Nunca autoriza envio automático."""
    f = f or (inv.finding() if inv else None)
    blockers: list[str] = []
    if not f:
        return {"decision": "NÃO ENVIAR", "blockers": ["nenhum achado selecionado"],
                "note": "Sem achado reproduzido, enviar queimaria reputação."}
    executed = [e for e in inv.evidence_by_ids(f.evidence_ids)
                if e.executed and e.kind in ("test_run", "poc_run")]
    if RANK.get(f.state, 0) < RANK["REPRODUCED"] or not executed:
        blockers.append("sem PoC/teste local executado com log real (estado abaixo de REPRODUCED)")
    if not inv.duplicates or not inv.duplicates.get("sources_ran"):
        blockers.append("duplicata/novidade não checada")
    elif inv.duplicates.get("strong_matches"):
        blockers.append("duplicata forte encontrada")
    if (f.demonstrated_impact or INSUFFICIENT) == INSUFFICIENT and \
            RANK.get(f.state, 0) < RANK["SECURITY_IMPACT_CONFIRMED"]:
        blockers.append("impacto de segurança não demonstrado/confirmado pela pesquisadora")
    commit = str(inv.project_info.get("commit_sha") or "")
    if not commit or commit.startswith("NOT AVAILABLE"):
        blockers.append("commit/versão afetada não registrada")
    if blockers:
        return {"decision": "NÃO ENVIAR", "blockers": blockers,
                "note": "Hipótese não é confirmação. Completar evidência antes de qualquer envio privado."}
    return {"decision": "PRONTO PARA REVISÃO PRIVADA DA PESQUISADORA", "blockers": [],
            "note": "OSPH não envia nada automaticamente; a pesquisadora revisa e decide o canal privado."}


# ---------------------------------------------------------------- hot-area deep read (2.1)
HOT_AREA_DEFS: dict[str, dict] = {
    "safe_join/path traversal": {"terms": ["safe_join", "send_from_directory", "send_file", "secure_filename"],
                                 "files": ["utils", "helpers", "serving", "static"]},
    "debugger": {"terms": ["debugger", "DebuggedApplication", "evalex", "pin_security"],
                 "files": ["debug"]},
    "multipart parser": {"terms": ["multipart", "MultiPartParser", "parse_multipart", "formparser"],
                         "files": ["multipart", "formparser", "sansio"]},
    "cookie/sessão": {"terms": ["set_cookie", "dump_cookie", "parse_cookie", "session", "secret_key"],
                      "files": ["cookie", "session", "http"]},
    "proxy fix": {"terms": ["ProxyFix", "x_forwarded", "forwarded"],
                  "files": ["proxy_fix", "middleware"]},
    "redirect/header": {"terms": ["redirect", "Location", "headers", "header"],
                        "files": ["wrappers", "response", "http", "sansio"]},
    "auth/autorização": {"terms": ["auth", "authorize", "permission", "login_required"],
                         "files": ["auth"]},
    "parser/desserialização": {"terms": ["parse", "loads", "deserialize", "unmarshal"],
                               "files": ["parser", "sansio"]},
}


def scan_hot_areas(root: Path, inv, areas: list[str] | None = None,
                   max_files: int = 4000) -> list[dict]:
    """Lê função/chamadores/testes das áreas quentes pedidas. Não inventa achado.

    Para cada área: locais de produção encontrados, hipóteses existentes ali,
    e motivo de descarte quando não há hipótese forte (guard presente, sem
    fluxo source->sink, só padrão genérico, triagem por design...).
    """
    from .analysis.engine import iter_files
    from .analysis.languages import detect_language, is_test_file
    root = Path(root)
    wanted = areas or list(HOT_AREA_DEFS)
    review: list[dict] = []
    if not root.is_dir():
        inv.stats["hot_area_review"] = review
        return review
    # index production files once (bounded)
    prod_files: list[tuple[Path, str, str]] = []
    for p in iter_files(root):
        if len(prod_files) >= max_files:
            break
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            continue
        if is_production(rel) and not is_test_file(rel):
            prod_files.append((p, rel, detect_language(p)))
    ranked = apply_ranking(inv)
    for area in wanted:
        spec = HOT_AREA_DEFS.get(area, {"terms": [area.split("/")[0].strip()], "files": []})
        locations, guards_seen = [], 0
        for p, rel, lang in prod_files:
            if len(locations) >= 12:
                break
            name_hit = any(t in rel.lower() for t in spec["files"])
            try:
                if p.stat().st_size > 1_000_000:
                    continue
                lines = p.read_text(errors="ignore").splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                if any(t in line for t in spec["terms"]):
                    ctx = extract_context(rel, lang, lines, i)
                    guards_seen += len(ctx.get("guards") or [])
                    locations.append({"file": rel, "line": i, "code": redact(line.strip()[:200]),
                                      "function": ctx.get("function", ""),
                                      "function_lines": [ctx.get("function_start"), ctx.get("function_end")],
                                      "callers_same_file": len(ctx.get("callers_same_file") or []),
                                      "guards": len(ctx.get("guards") or [])})
                    break  # um local por arquivo basta para mapear a área
            _ = name_hit
        area_findings = [f for f in ranked
                         if any(t.lower() in f"{f.file} {f.function} {f.title}".lower()
                                for t in spec["terms"] + spec["files"])]
        strong = [f for f in area_findings if f.score >= 40 and {str(x.get("role","")) for x in (f.flow or [])} & {"source", "sink"}]
        if strong:
            verdict_txt = f"{len(strong)} hipótese(s) forte(s) nesta área (ver topo ranqueado)"
            discard = ""
        elif area_findings:
            verdict_txt = "nenhuma hipótese forte nesta área"
            discard = ("sinais existentes fracos/genéricos (score baixo, sem fluxo source->sink "
                       "provado ou com guard próximo); não promover sem PoC local")
        elif locations:
            verdict_txt = "nenhuma hipótese forte nesta área"
            discard = ("código de produção localizado e lido (função/chamadores/guards), "
                       "sem sinal source->sink nem divergência de promessa de segurança; "
                       f"guards/validações vistos: {guards_seen}")
        else:
            verdict_txt = "área não localizada em produção"
            discard = "termos/arquivos da área não encontrados em código de produção (busca limitada)"
        review.append({"area": area, "locations": locations[:8], "verdict": verdict_txt,
                       "discard_reason": discard,
                       "findings": [f.ref() for f in area_findings[:5]]})
    inv.stats["hot_area_review"] = review
    return review


# ---------------------------------------------------------------- issue-first (offline)
def load_local_issues(root: Path) -> dict:
    root = Path(root)
    candidates = [root / ".osph" / "issues.json", root / "issues.json",
                  root / ".github" / "issues.json"]
    issues: list[dict] = []
    source = ""
    for p in candidates:
        if p.is_file():
            try:
                data = json.loads(p.read_text(errors="ignore"))
                issues = data if isinstance(data, list) else data.get("issues", [])
                source = str(p)
                break
            except ValueError:
                continue
    ranked = []
    for it in issues if isinstance(issues, list) else []:
        if not isinstance(it, dict):
            continue
        title = str(it.get("title", ""))
        labels = " ".join(str(x) for x in it.get("labels", []) or [])
        hot, _ = hotspot_score("", "", "", "", title + " " + labels)
        has_pr = bool(it.get("pr") or it.get("pull_request") or it.get("linked_pr"))
        ranked.append({"id": it.get("id") or it.get("number"), "title": title[:200],
                       "labels": labels, "has_pr": has_pr, "hot_score": hot,
                       "action": "descartar: já tem PR" if has_pr else "investigar primeiro"})
    ranked.sort(key=lambda x: (x["has_pr"], -x["hot_score"]))
    return {"source": source or "NOT RUN (sem issues.json local; rede não usada)",
            "issues": ranked[:50], "offline": True}


# ---------------------------------------------------------------- context enrichment across repo
def enrich_context(root: Path, inv, limit: int = 80, max_files: int = 4000) -> dict:
    """Bounded caller/test search for top findings. Not a full call graph."""
    from .analysis.engine import iter_files
    from .analysis.languages import is_test_file
    root = Path(root)
    ranked = apply_ranking(inv)[:limit]
    names = {f.function: f for f in ranked if f.function and len(f.function) > 2}
    if not names or not root.is_dir():
        return {"searched_files": 0, "functions": len(names)}
    pat = re.compile(r"\b(" + "|".join(re.escape(n) for n in list(names)[:80]) + r")\s*\(")
    searched = 0
    for p in iter_files(root):
        if searched >= max_files:
            break
        try:
            if p.stat().st_size > 1_000_000:
                continue
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        searched += 1
        rel = str(p.relative_to(root))
        for i, line in enumerate(text.splitlines(), 1):
            m = pat.search(line)
            if not m:
                continue
            f = names[m.group(1)]
            if rel == f.file and abs(i - f.line) < 3:
                continue
            item = {"file": rel, "line": i, "code": redact(line.strip()[:240])}
            ctx = f.context or {}
            key = "neighbor_tests" if is_test_file(rel) else "callers"
            lst = ctx.setdefault(key, [])
            if item not in lst and len(lst) < 8:
                lst.append(item)
            f.context = ctx
    apply_ranking(inv)
    inv.stats["context_enrichment"] = {"searched_files": searched, "functions": len(names),
                                       "note": "busca limitada de chamadores/testes; não é call graph completo"}
    return inv.stats["context_enrichment"]


# ---------------------------------------------------------------- deep AI analysis (2.1)
def build_evidence_packets(root: Path, inv, areas: list[str] | None = None,
                           max_packets: int = 6, max_chars: int = 14000) -> list[dict]:
    """Pacotes de evidência: função inteira + chamadores + testes vizinhos.

    Só arquivos de produção de área quente. Cada linha vai numerada para a IA
    citar arquivo:linha — e a citação é validada localmente depois.
    """
    from .analysis.languages import detect_language, is_test_file
    root = Path(root)
    review = inv.stats.get("hot_area_review") or scan_hot_areas(root, inv, areas)
    packets, seen = [], set()
    # testes vizinhos: mapa função -> arquivos de teste que a citam (limitado)
    for area in review:
        for loc in area.get("locations", []):
            rel, line = loc["file"], loc["line"]
            if (rel, loc.get("function")) in seen or len(packets) >= max_packets:
                continue
            seen.add((rel, loc.get("function")))
            p = root / rel
            try:
                lines = p.read_text(errors="ignore").splitlines()
            except OSError:
                continue
            lang = detect_language(p)
            ctx = extract_context(rel, lang, lines, line, loc.get("function", ""))
            start, end = ctx["function_start"], min(ctx["function_end"], ctx["function_start"] + 160)
            numbered = "\n".join(f"{i}: {redact(lines[i - 1].rstrip()[:220])}"
                                 for i in range(max(1, start - 6), end + 1))
            neighbor = []
            fname = ctx.get("function") or loc.get("function", "")
            if fname:
                from .analysis.engine import iter_files
                for tp in iter_files(root):
                    if len(neighbor) >= 3:
                        break
                    trel = str(tp.relative_to(root)) if root.is_dir() else tp.name
                    if not is_test_file(trel):
                        continue
                    try:
                        ttext = tp.read_text(errors="ignore")
                    except OSError:
                        continue
                    for i, tl in enumerate(ttext.splitlines(), 1):
                        if fname in tl:
                            neighbor.append({"file": trel, "line": i,
                                             "code": redact(tl.strip()[:200])})
                            break
            packets.append({"area": area["area"], "file": rel, "line": line,
                            "function": fname, "function_lines": [start, end],
                            "code_numbered": numbered[:max_chars],
                            "callers_same_file": ctx.get("callers_same_file", []),
                            "guards": ctx.get("guards", []),
                            "promises": ctx.get("promises", []),
                            "neighbor_tests": neighbor})
    return packets


def _validate_citation(root: Path, cite: dict) -> tuple[bool, str, str]:
    """Citação só vale se arquivo de produção existe, linha existe e o trecho
    citado aparece de verdade na janela da linha. Alucinação é descartada."""
    rel = str(cite.get("file", "")).strip().lstrip("/")
    try:
        line = int(cite.get("line", 0))
    except (TypeError, ValueError):
        return False, "linha inválida", ""
    if not rel or ".." in rel.split("/"):
        return False, "arquivo inválido", ""
    if not is_production(rel):
        return False, f"arquivo fora de produção: {rel}", ""
    p = Path(root) / rel
    if not p.is_file():
        return False, f"arquivo inexistente citado: {rel}", ""
    lines = p.read_text(errors="ignore").splitlines()
    if not (1 <= line <= len(lines)):
        return False, f"linha inexistente citada: {rel}:{line} (arquivo tem {len(lines)})", ""
    quote = str(cite.get("quote", "")).strip()
    window = "\n".join(lines[max(0, line - 3):line + 2])
    if quote:
        norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()  # noqa: E731
        if norm(quote)[:80] not in norm(window):
            return False, f"trecho citado não existe em {rel}:{line}: {quote[:80]!r}", ""
    return True, "", redact(lines[line - 1].strip()[:240])


def run_deep_analysis(inv, root: Path, complete, areas: list[str] | None = None,
                      max_packets: int = 6) -> dict:
    """Análise profunda com IA configurada + validação local + revisor adversarial.

    `complete(messages) -> {ok, text, provider, model, error, errors}` é injetável
    (testável com mock). Sem provedor: declara NÃO EXECUTADA, não finge.
    Verdade inclui nenhuma hipótese forte — nunca promete achar vulnerabilidade.
    """
    from .evidence.model import Finding
    root = Path(root)
    result = {"status": "NOT RUN", "packets": 0, "proposed": 0, "accepted": 0,
              "rejected_citations": [], "adversarial": [], "errors": [],
              "note": "análise profunda IA não executada"}
    if complete is None:
        inv.stats["deep_analysis"] = {**result,
                                      "note": "análise profunda IA NÃO EXECUTADA (offline/sem provedor "
                                              "autorizado); resultado é só estático local"}
        return inv.stats["deep_analysis"]
    packets = build_evidence_packets(root, inv, areas, max_packets=max_packets)
    result["packets"] = len(packets)
    if not packets:
        result["note"] = "nenhum pacote de evidência de área quente em produção"
        inv.stats["deep_analysis"] = result
        return result
    prompt = (
        LUNA_METHOD + "\n\nANÁLISE PROFUNDA. Abaixo pacotes de evidência numerados. "
        "Proponha hipóteses SOMENTE se houver source, sink, impacto plausível e citação exata. "
        "Se não houver hipótese forte, responda {\"hypotheses\": []} — nenhuma hipótese forte é "
        "resposta verdadeira e aceita. Não invente arquivo, linha, função ou CVE. "
        "Responda APENAS JSON: {\"hypotheses\": [{\"title\": str, \"cwe\": str, "
        "\"source\": {\"file\": str, \"line\": int, \"quote\": str}, "
        "\"sink\": {\"file\": str, \"line\": int, \"quote\": str}, "
        "\"impact\": str, \"missing_evidence\": [str], \"preconditions\": [str]}]}\n\n"
        + "\n\n".join(f"### ÁREA {pk['area']} — {pk['file']} função {pk['function']} "
                      f"linhas {pk['function_lines']}\n{pk['code_numbered']}\n"
                      f"chamadores: {pk['callers_same_file']}\nguards: {pk['guards']}\n"
                      f"testes vizinhos: {pk['neighbor_tests']}" for pk in packets))
    res = complete([{"role": "system", "content": "Você é pesquisadora de segurança cética. "
                                                   "Citação inexistente é descartada."},
                    {"role": "user", "content": prompt}])
    if not res or not res.get("ok"):
        errs = (res or {}).get("errors") or [(res or {}).get("error", "sem resposta")]
        result["errors"] = [redact(str(e))[:300] for e in errs]
        result["note"] = ("análise profunda IA NÃO EXECUTADA: provedor não respondeu "
                          f"({'; '.join(result['errors'][:3])}); seguindo só com estático local")
        inv.stats["deep_analysis"] = result
        return result
    result["status"] = "EXECUTED"
    result["provider"] = res.get("provider"); result["model"] = res.get("model")
    m = re.search(r"\{.*\}", res.get("text", ""), re.S)
    try:
        data = json.loads(m.group(0)) if m else {}
    except ValueError:
        data = {}
    hyps = data.get("hypotheses") or []
    result["proposed"] = len(hyps)
    accepted = []
    for h in hyps[:10]:
        if not isinstance(h, dict):
            continue
        ok_s, why_s, code_s = _validate_citation(root, h.get("source") or {})
        ok_k, why_k, code_k = _validate_citation(root, h.get("sink") or {})
        if not (ok_s and ok_k):
            result["rejected_citations"].append(
                {"title": str(h.get("title", ""))[:120],
                 "reason": why_s or why_k})
            continue
        src, sink = h["source"], h["sink"]
        f = Finding(title=str(h.get("title", "Hipótese de análise profunda"))[:200],
                    category="deep-analysis", cwe=str(h.get("cwe", "CWE-693"))[:20],
                    file=str(sink["file"]), line=int(sink["line"]), snippet=code_k,
                    rule_id="method.deep_ai", security_area="trust_boundary",
                    confidence="medium", state="HYPOTHESIS",
                    flow=[{"file": str(src["file"]), "line": int(src["line"]),
                           "code": code_s, "role": "source"},
                          {"file": str(sink["file"]), "line": int(sink["line"]),
                           "code": code_k, "role": "sink"}],
                    potential_impact=str(h.get("impact", ""))[:500],
                    preconditions=[str(x)[:200] for x in (h.get("preconditions") or [])][:5],
                    snippet_sha256=sha256_bytes(code_k.encode()))
        f.reviewer = {"ai_deep": {"provider": res.get("provider"), "model": res.get("model"),
                                  "missing_evidence": [str(x)[:200] for x in
                                                       (h.get("missing_evidence") or [])][:6],
                                  "note": "hipótese IA com citação validada localmente; "
                                          "não é confirmação"}}
        # dedup contra achado existente mesmo sink
        if any(x.file == f.file and x.line == f.line for x in inv.findings):
            result["rejected_citations"].append({"title": f.title, "reason": "duplicada de sinal existente"})
            continue
        inv.findings.append(f)
        accepted.append(f)
    result["accepted"] = len(accepted)
    # revisor adversarial: tenta derrubar cada aceita
    for f in accepted:
        adv = complete([{"role": "system", "content": "Você é revisor adversarial. Tente derrubar."},
                        {"role": "user", "content":
                         f"Hipótese: {f.title} em {f.ref()}. Fluxo: {f.flow}. "
                         f"Impacto alegado: {f.potential_impact}. "
                         "Se for comportamento por design/documentado, guard eficaz ou sem impacto, "
                         "responda JSON {\"verdict\": \"por_design\", \"motivo\": str}. "
                         "Se sobreviver, {\"verdict\": \"investigar\", \"motivo\": str}. Só JSON."}])
        verdict_txt, motivo = "investigar", "revisor adversarial não respondeu; mantida como hipótese"
        if adv and adv.get("ok"):
            mm = re.search(r"\{.*\}", adv.get("text", ""), re.S)
            try:
                dd = json.loads(mm.group(0)) if mm else {}
            except ValueError:
                dd = {}
            if dd.get("verdict") in ("por_design", "provavel_falso_positivo", "investigar", "promissor"):
                verdict_txt, motivo = dd["verdict"], str(dd.get("motivo", ""))[:400]
        f.reviewer = dict(f.reviewer or {})
        f.reviewer["ai_triage"] = {"verdict": verdict_txt, "motivo": motivo,
                                   "provider": (adv or {}).get("provider"),
                                   "note": "revisor adversarial; por_design rebaixa do topo"}
        result["adversarial"].append({"finding": f.ref(), "verdict": verdict_txt, "motivo": motivo})
    apply_ranking(inv)
    result["note"] = (f"análise profunda executada: {result['packets']} pacotes, "
                      f"{result['proposed']} propostas, {result['accepted']} aceitas com citação "
                      f"validada, {len(result['rejected_citations'])} rejeitadas (citação/duplicata). "
                      "Hipótese aceita não é vulnerabilidade confirmada.")
    inv.stats["deep_analysis"] = result
    return result


# ---------------------------------------------------------------- PoC local
ALLOWED_POC = {"python", "python3", "pytest", "go", "cargo", "node", "npm", "make",
               "mvn", "gradle", "./gradlew", "ctest", "ruby", "php"}
BLOCKED_POC = {"curl", "wget", "nc", "netcat", "ncat", "ssh", "scp", "ftp", "telnet",
               "nmap", "masscan", "hydra", "sqlmap", "metasploit", "msfconsole", "sh", "bash", "zsh"}


def _git_commit(cwd: Path) -> str:
    try:
        r = subprocess.run(["git", "-C", str(cwd), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=10)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def run_poc(inv, f, cmd: list[str], cwd: Path, *, phase: str = "before",
            expected_marker: str = "", timeout: int = 300, cfg=None,
            extra_files: dict | None = None, promote: bool = True) -> dict:
    """Executa PoC/teste SOMENTE local no sandbox (rede desligada).

    Reproduzido só se phase=before, exit_code != 0 e (se houver marcador)
    o marcador aparece na saída real. Qualquer outro caso é registrado como
    executado/não reproduzido ou NOT RUN — nunca vira confirmação por texto.
    """
    from .security import sandbox
    cwd = Path(cwd).resolve()
    started = now_iso()
    base = {"phase": phase, "cmd": list(cmd), "cmd_str": " ".join(shlex.quote(c) for c in cmd),
            "cwd": str(cwd), "started_at": started, "expected_marker": expected_marker,
            "commit_sha": _git_commit(cwd) or str(inv.project_info.get("commit_sha") or ""),
            "finding": f.id if f else "", "network": "disabled (sandbox)"}
    exe = Path(cmd[0]).name if cmd else ""
    reason = ""
    if not cmd:
        reason = "comando vazio"
    elif exe in BLOCKED_POC or cmd[0] in BLOCKED_POC:
        reason = f"executável bloqueado para PoC local: {exe} (sem exploração contra terceiros/rede)"
    elif exe not in ALLOWED_POC and cmd[0] not in ALLOWED_POC:
        reason = f"executável fora da allowlist local de testes: {exe}"
    elif not cwd.is_dir():
        reason = f"cwd não existe: {cwd}"
    elif any(re.search(r"https?://", c) for c in cmd):
        reason = "URL no comando: PoC é local, sem alvo externo"
    if reason:
        rec = {**base, "status": "NOT RUN", "exit_code": None, "stdout": "", "stderr": reason,
               "finished_at": now_iso(), "log_sha256": sha256_bytes(reason.encode()),
               "reproduced": False}
        inv.poc_runs.append(rec)
        inv.add_evidence(EvidenceRecord(kind="poc_run", summary=f"PoC NOT RUN: {reason}",
                                        executed=False, data=rec, sha256=rec["log_sha256"]))
        return rec
    # cópia isolada do lab: original nunca é tocado pela PoC
    import shutil
    import time as _time
    dest = paths.sub("workspaces") / (f"poc-{_time.time_ns()}-"
        f"{sha256_bytes(str(cwd).encode())[:8]}-{(f.id if f else 'lab').lower()}")
    try:
        n_files = sum(1 for _ in cwd.rglob("*") if _.is_file())
        if n_files > 20000:
            raise OSError(f"lab grande demais para cópia isolada ({n_files} arquivos); foque num componente")
        shutil.copytree(cwd, dest, ignore=shutil.ignore_patterns(
            ".osph-home", "__pycache__", ".git", "node_modules", ".venv"))
    except OSError as e:
        rec = {**base, "status": "NOT RUN", "exit_code": None, "stdout": "",
               "stderr": f"NOT RUN: cópia isolada do lab falhou: {e}",
               "finished_at": now_iso(), "log_sha256": sha256_bytes(str(e).encode()),
               "reproduced": False}
        inv.poc_runs.append(rec)
        return rec
    # arquivos do harness entram SÓ na cópia isolada, nunca no original
    for rel, content in (extra_files or {}).items():
        rel_p = Path(str(rel))
        if rel_p.is_absolute() or ".." in rel_p.parts:
            continue
        hp = dest / rel_p
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(str(content), encoding="utf-8")
    base["source_cwd"] = str(cwd)
    base["cwd"] = str(dest)
    base["extra_files"] = sorted(str(k) for k in (extra_files or {}))
    cwd = dest
    limits = dict(cfg.get("limits", {})) if cfg else {}
    r = sandbox.run(list(cmd), cwd, timeout=timeout, network=False, limits=limits,
                    backend=cfg.get("sandbox.backend", "auto") if cfg else "auto")
    stdout, stderr = r.get("stdout") or "", r.get("stderr") or ""
    combined = stdout + "\n" + stderr
    marker_found = bool(expected_marker and expected_marker in combined)
    behavior = bool(phase == "before" and r.get("exit_code") not in (0, None)
                    and (marker_found if expected_marker else True))
    reproduced = bool(behavior and promote)
    status = ("NOT RUN" if r.get("exit_code") is None and not r.get("timed_out")
              else "TIMEOUT" if r.get("timed_out")
              else "REPRODUCED" if reproduced
              else "BEHAVIOR_OBSERVED" if behavior
              else "PASS" if r.get("exit_code") == 0 else "FAIL")
    rec = {**base, "status": status, "exit_code": r.get("exit_code"),
           "stdout": stdout[-20000:], "stderr": stderr[-20000:],
           "stdout_sha256": sha256_bytes(stdout.encode()),
           "stderr_sha256": sha256_bytes(stderr.encode()),
           "log_sha256": sha256_bytes(combined.encode()),
           "marker_found": marker_found, "reproduced": reproduced,
           "behavior_reproduced": behavior, "promoted": bool(reproduced),
           "duration_s": r.get("duration_s"), "sandbox_backend": r.get("sandbox_backend"),
           "network_isolated": r.get("network_isolated"), "finished_at": now_iso()}
    inv.poc_runs.append(rec)
    ev = inv.add_evidence(EvidenceRecord(
        kind="test_run", summary=f"PoC local {phase}: {status} exit={r.get('exit_code')} "
                                 f"cmd={rec['cmd_str']}",
        executed=r.get("exit_code") is not None,
        data={"phase": phase, "exit_code": r.get("exit_code"), "cmd": list(cmd),
              "cwd": str(cwd), "commit_sha": rec["commit_sha"],
              "log_sha256": rec["log_sha256"], "marker_found": marker_found,
              "started_at": started, "finished_at": rec["finished_at"]},
        sha256=rec["log_sha256"]))
    if f is not None:
        if ev.id not in f.evidence_ids:
            f.evidence_ids.append(ev.id)
        if reproduced and RANK.get(f.state, 0) < RANK["REPRODUCED"]:
            f.transition("REPRODUCED",
                         "PoC/teste local executado no sandbox falhou antes do patch com log real "
                         f"(sha256 {rec['log_sha256'][:16]}…)",
                         evidence=[ev], actor="poc")
    apply_ranking(inv)
    return rec


def poc_comparison(inv) -> dict:
    before = [r for r in inv.poc_runs if r.get("phase") == "before"]
    after = [r for r in inv.poc_runs if r.get("phase") == "after"]
    if not before and not after:
        return {"status": "NOT RUN", "reason": "nenhuma PoC local executada"}
    return {"before": before[-1]["status"] if before else "NOT RUN",
            "after": after[-1]["status"] if after else "NOT RUN",
            "before_exit": before[-1].get("exit_code") if before else None,
            "after_exit": after[-1].get("exit_code") if after else None}

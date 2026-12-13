"""Log / stack-trace interpretation and correlation with available source."""
from __future__ import annotations

import re
from pathlib import Path

from ..security.redact import redact

FRAME_RX = [
    ("Python", re.compile(r'File "(?P<file>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>[\w<>.]+))?')),
    ("Go", re.compile(r"^\s*(?P<file>[\w./@\-]+\.go):(?P<line>\d+)", re.M)),
    ("Go-func", re.compile(r"^(?P<func>[\w./*()\-]+)\(.*\)$", re.M)),
    ("Java", re.compile(r"at (?P<func>[\w.$<>]+)\((?P<file>[\w.]+\.(?:java|kt)):(?P<line>\d+)\)")),
    ("Node", re.compile(r"at (?:(?P<func>[\w.$<>\[\] ]+) )?\(?(?P<file>[^\s():]+\.[jt]sx?):(?P<line>\d+):\d+\)?")),
    ("Rust", re.compile(r"(?:panicked at |at )(?P<file>[\w./\-]+\.rs):(?P<line>\d+)")),
    ("C/ASan", re.compile(r"#\d+ 0x[0-9a-f]+ in (?P<func>\S+) (?P<file>[^\s:]+\.(?:c|cc|cpp|h)):(?P<line>\d+)")),
]
ERROR_RX = re.compile(r"(?i)(error|exception|panic|traceback|fatal|segmentation fault|sigsegv|denied|"
                      r"forbidden|unauthori[sz]ed|overflow|addresssanitizer|assert|failed)")
SECURITY_HINTS = [
    (r"(?i)permission denied|EACCES|operation not permitted", "Falha de permissão (verificar fronteira de privilégio)"),
    (r"(?i)unauthori[sz]ed|forbidden|403|401", "Falha de autenticação/autorização registrada"),
    (r"(?i)heap-buffer-overflow|stack-buffer-overflow|use-after-free|double-free", "Erro de memória detectado por sanitizer"),
    (r"(?i)nil pointer dereference|null ?pointer|NullPointerException", "Desreferência nula (normalmente DoS)"),
    (r"(?i)\.\./|path traversal|outside of (the )?(base|root)", "Indício de caminho escapando do diretório base"),
    (r"(?i)x509|certificate|tls handshake", "Erro de TLS/certificado"),
    (r"(?i)race detected|DATA RACE", "Condição de corrida detectada (race detector)"),
    (r"(?i)token|password|secret|bearer", "Possível segredo presente no log (foi redigido)"),
]


def parse(text: str) -> dict:
    frames = []
    for lang, rx in FRAME_RX:
        if lang == "Go-func":
            continue
        for m in rx.finditer(text):
            d = m.groupdict()
            frames.append({"language": lang, "file": d.get("file"), "line": int(d["line"]),
                           "function": (d.get("func") or "").strip() or "?"})
    errors = [redact(l.strip()[:300]) for l in text.splitlines() if ERROR_RX.search(l)][:30]
    hints = []
    for rx, label in SECURITY_HINTS:
        if re.search(rx, text):
            hints.append(label)
    return {"frames": frames[:200], "error_lines": errors, "security_hints": hints,
            "lines": text.count("\n") + 1}


def correlate(parsed: dict, root: Path | None) -> list[dict]:
    """Map frames to files that really exist in the available source tree."""
    out = []
    if not root or not Path(root).is_dir():
        return out
    root = Path(root)
    cache: dict[str, Path | None] = {}
    for fr in parsed["frames"]:
        f = fr.get("file") or ""
        if f in cache:
            p = cache[f]
        else:
            p = None
            cand = Path(f)
            if cand.is_absolute() and cand.exists() and str(cand).startswith(str(root)):
                p = cand
            else:
                parts = cand.parts
                for i in range(len(parts)):
                    trial = root.joinpath(*parts[i:])
                    if trial.is_file():
                        p = trial
                        break
                if p is None and cand.name:
                    hits = list(root.rglob(cand.name))[:2] if len(cand.name) > 3 else []
                    p = hits[0] if len(hits) == 1 else None
            cache[f] = p
        if p is not None:
            try:
                lines = p.read_text(errors="ignore").splitlines()
                code = lines[fr["line"] - 1].strip() if 0 < fr["line"] <= len(lines) else ""
            except OSError:
                code = ""
            out.append({**fr, "resolved": str(p.relative_to(root)), "code": redact(code[:200])})
    return out


def interpret(text: str, root: Path | None = None) -> dict:
    parsed = parse(text)
    corr = correlate(parsed, root)
    if corr:
        top = corr[0]
        root_cause = {"status": "HYPOTHESIS",
                      "location": f"{top['resolved']}:{top['line']}", "function": top["function"],
                      "code": top.get("code", ""),
                      "explanation": "Frame mais interno do stack trace que existe no código disponível. "
                                     "É o ponto de falha observado; a causa raiz precisa ser confirmada lendo o "
                                     "fluxo que leva até ele e, se possível, reproduzindo."}
    elif parsed["frames"]:
        root_cause = {"status": "INSUFFICIENT_EVIDENCE",
                      "explanation": "O log tem frames, mas os arquivos não estão no código disponível. "
                                     "Envie a pasta/commit correspondente para correlacionar."}
    else:
        root_cause = {"status": "INSUFFICIENT_EVIDENCE",
                      "explanation": "Sem stack trace reconhecível; o log sozinho não identifica causa raiz."}
    return {**parsed, "correlated": corr, "root_cause": root_cause,
            "note": "Um log isolado não prova vulnerabilidade."}

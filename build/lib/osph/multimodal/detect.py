"""Automatic identification of what the researcher sent (path, URL or pasted text)
and honest extraction. If something cannot be read, the result says so."""
from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from pathlib import Path

from ..analysis.languages import CODE_LANGS, detect_language

MAGIC = [(b"\x89PNG", "image"), (b"\xff\xd8\xff", "image"), (b"GIF8", "image"), (b"%PDF", "pdf"),
         (b"PK\x03\x04", "zip"), (b"BM", "image")]
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
        ".webp": "image/webp", ".bmp": "image/bmp"}

GH = re.compile(r"https?://github\.com/([\w.-]+)(?:/([\w.-]+))?(?:/(issues|pull|blob|tree|commit|security/advisories)/([^\s#?]+))?")
PATH_TOKEN = re.compile(r"""(?:^|\s|["'])((?:~|\.{1,2}|/)[^\s"'<>|;]*|[A-Za-z]:\\[^\s"'<>|;]*)""")


def classify_text(text: str) -> str:
    t = text or ""
    head = t[:20000]
    if re.search(r"^diff --git |^--- a/.*\n\+\+\+ b/|^@@ -\d+(,\d+)? \+\d+", head, re.M):
        return "diff"
    if re.search(r"Traceback \(most recent call last\)|^goroutine \d+ \[|^panic: |Exception in thread|"
                 r"^\s+at [\w.$]+\([\w.]+\.(java|kt):\d+\)|^\s+at .+ \(.+:\d+:\d+\)|thread '.+' panicked at|"
                 r"AddressSanitizer|UndefinedBehaviorSanitizer|SIGSEGV", head, re.M):
        return "stack_trace"
    if re.search(r"^(=== RUN|--- (FAIL|PASS):|FAIL\s|ok\s+\S+\s+[\d.]+s|Ran \d+ tests?|=+ .*(passed|failed).* =+|"
                 r"Tests?:\s+\d+ (passed|failed)|test result: (ok|FAILED))", head, re.M):
        return "test_results"
    s = head.strip()
    if s[:1] in "{[":
        try:
            json.loads(t)
            return "json"
        except ValueError:
            pass
    if len(re.findall(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}|^\[?(INFO|WARN|WARNING|ERROR|DEBUG|FATAL)\]?|"
                      r"^[IWEF]\d{4} \d{2}:\d{2}:\d{2}", head, re.M)) >= 2:
        return "log"
    if re.search(r"^#{1,6} |\n#{1,6} ", head) and ("Vulnerab" in head or "Report" in head or "Relat" in head):
        return "report"
    if re.search(r"^\s*(def |class |import |from \w+ import|func |package |#include|fn |public class |"
                 r"const |let |function |<\?php)", head, re.M):
        return "source_code"
    if re.search(r"^#{1,6} ", head, re.M):
        return "markdown"
    return "text"


def detect(item: str) -> dict:
    item = (item or "").strip()
    m = GH.match(item)
    if m:
        org, repo, kind, rest = m.groups()
        if not repo:
            return {"kind": "github_org", "org": org, "url": item}
        repo = repo.removesuffix(".git")
        k = {"issues": "github_issue", "pull": "github_pr", "blob": "github_file", "tree": "github_repo",
             "commit": "github_commit", "security/advisories": "github_advisory"}.get(kind or "", "github_repo")
        return {"kind": k, "org": org, "repo": repo, "ref": rest, "url": item}
    if re.match(r"https?://", item):
        return {"kind": "url", "url": item}
    p = Path(item).expanduser()
    try:
        exists = p.exists()
    except OSError:
        exists = False
    if exists:
        if p.is_dir():
            return {"kind": "directory", "path": str(p.resolve())}
        try:
            with open(p, "rb") as f:
                head = f.read(16)
        except OSError as e:
            return {"kind": "unreadable", "path": str(p), "error": str(e)}
        for sig, kind in MAGIC:
            if head.startswith(sig):
                return {"kind": kind, "path": str(p.resolve())}
        if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            return {"kind": "image", "path": str(p.resolve())}
        if p.suffix.lower() in IMAGE_EXT:
            return {"kind": "image", "path": str(p.resolve())}
        if p.suffix.lower() in (".patch", ".diff"):
            return {"kind": "diff", "path": str(p.resolve())}
        lang = detect_language(p)
        if lang in CODE_LANGS:
            return {"kind": "source_code", "path": str(p.resolve()), "language": lang}
        try:
            sample = p.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError as e:
            return {"kind": "unreadable", "path": str(p), "error": str(e)}
        if p.suffix.lower() == ".json":
            return {"kind": "json", "path": str(p.resolve())}
        return {"kind": classify_text(sample) if p.suffix.lower() != ".md" else "markdown",
                "path": str(p.resolve())}
    return {"kind": "pasted_" + classify_text(item), "text": item}


def find_inputs(message: str) -> list[dict]:
    """Pull GitHub URLs and existing local paths out of a natural-language message."""
    found = []
    for m in GH.finditer(message):
        found.append(detect(m.group(0)))
    tokens = [m.group(1) for m in PATH_TOKEN.finditer(message)]
    tokens += [w.strip("\"'`") for w in message.split() if ("/" in w or "\\" in w or re.search(r"\.\w{1,5}$", w))
               and not w.startswith("http")]
    for tok in tokens:
        tok = tok.rstrip(".,;:)!?")
        if len(tok) < 2:
            continue
        try:
            if Path(tok).expanduser().exists():
                d = detect(tok)
                if d not in found:
                    found.append(d)
        except OSError:
            continue
    return found


def extract(info: dict, max_chars: int = 400_000) -> dict:
    """Returns {"ok", "text", "method", "note", optional "image_b64"/"mime"}."""
    kind, path = info.get("kind"), info.get("path")
    if not path:
        return {"ok": bool(info.get("text")), "text": info.get("text", ""), "method": "inline"}
    p = Path(path)
    if kind == "pdf":
        if shutil.which("pdftotext"):
            r = subprocess.run(["pdftotext", "-layout", "-l", "200", str(p), "-"], capture_output=True,
                               text=True, timeout=120)
            if r.returncode == 0 and r.stdout.strip():
                return {"ok": True, "text": r.stdout[:max_chars], "method": "pdftotext"}
            return {"ok": False, "text": "", "method": "pdftotext",
                    "note": "PDF sem texto extraível (provavelmente escaneado). Posso tentar OCR por imagem."}
        try:
            import pypdf  # type: ignore
            reader = pypdf.PdfReader(str(p))
            text = "\n".join((pg.extract_text() or "") for pg in reader.pages[:200])
            return {"ok": bool(text.strip()), "text": text[:max_chars], "method": "pypdf"}
        except Exception:  # noqa: BLE001
            return {"ok": False, "text": "", "method": "none",
                    "note": "Não consegui ler o PDF: instale poppler-utils (pdftotext) ou pypdf."}
    if kind == "image":
        data = p.read_bytes()
        res = {"ok": False, "text": "", "method": "none", "mime": MIME.get(p.suffix.lower(), "image/png"),
               "image_b64": base64.b64encode(data).decode() if len(data) < 8_000_000 else None}
        if shutil.which("tesseract"):
            r = subprocess.run(["tesseract", str(p), "-", "-l", "eng+por"], capture_output=True, text=True,
                               timeout=120)
            if r.returncode != 0:   # Portuguese pack may be missing
                r = subprocess.run(["tesseract", str(p), "-"], capture_output=True, text=True, timeout=120)
            if r.returncode == 0 and r.stdout.strip():
                res.update(ok=True, text=r.stdout[:max_chars], method="ocr-tesseract",
                           note="Texto obtido por OCR local; pode conter erros de reconhecimento.")
                return res
        res["note"] = ("Não consegui extrair texto da imagem localmente (sem OCR disponível ou sem texto). "
                       "Um provedor multimodal pode descrevê-la, se você autorizar o envio.")
        return res
    if kind == "zip":
        return {"ok": True, "text": "", "method": "zip", "note": "Arquivo ZIP: será extraído com proteção."}
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
        return {"ok": True, "text": text[:max_chars], "method": "read",
                "note": "arquivo truncado para caber na memória" if len(text) > max_chars else ""}
    except OSError as e:
        return {"ok": False, "text": "", "method": "read", "note": f"Não consegui ler o arquivo: {e}"}

"""Minimal HTTP client (stdlib) with timeouts, size limits and HTML→text."""
from __future__ import annotations

import html
import json
import re
import ssl
import urllib.error
import urllib.request

UA = "OpenSourcePatchHunter/1.0 (+https://cyberhuntlab.com.br; security research)"


class FetchError(Exception):
    pass


def fetch(url: str, timeout: int = 15, max_bytes: int = 3_000_000, headers: dict | None = None,
          data: bytes | None = None, method: str | None = None) -> tuple[int, str, str]:
    if not url.lower().startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise FetchError("Somente HTTPS (ou localhost para testes) é permitido.")
    h = {"User-Agent": UA, "Accept": "*/*"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            body = r.read(max_bytes + 1)
            if len(body) > max_bytes:
                body = body[:max_bytes]
            ctype = r.headers.get("Content-Type", "")
            charset = "utf-8"
            m = re.search(r"charset=([\w-]+)", ctype)
            if m:
                charset = m.group(1)
            return r.status, ctype, body.decode(charset, errors="replace")
    except urllib.error.HTTPError as e:
        raise FetchError(f"HTTP {e.code}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise FetchError(f"{type(e).__name__}: {getattr(e, 'reason', e)}") from e


def fetch_json(url: str, **kw):
    _, _, text = fetch(url, **kw)
    return json.loads(text)


def html_to_text(raw: str) -> str:
    raw = re.sub(r"(?is)<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", raw)
    raw = re.sub(r"(?i)<br\s*/?>|</(p|div|li|h[1-6]|tr)>", "\n", raw)
    raw = re.sub(r"<[^>]+>", " ", raw)
    raw = html.unescape(raw)
    raw = re.sub(r"[ \t\r\f\v]+", " ", raw)
    return re.sub(r"\n\s*\n+", "\n", raw).strip()


def page_title(raw: str) -> str:
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", raw)
    return html.unescape(m.group(1)).strip()[:200] if m else ""

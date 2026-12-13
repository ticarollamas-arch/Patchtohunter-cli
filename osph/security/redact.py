"""Secret redaction for anything that leaves memory: logs, reports, AI prompts, UI."""
from __future__ import annotations

import re

_RULES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
     "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bsk-(?:ant-|proj-|or-v1-)?[A-Za-z0-9_\-]{20,}\b"), "[REDACTED API KEY]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"), "[REDACTED API KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "[REDACTED GOOGLE KEY]"),
    (re.compile(r"\bnvapi-[A-Za-z0-9_\-]{20,}\b"), "[REDACTED API KEY]"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "[REDACTED HF TOKEN]"),
    (re.compile(r"\bxox[abpors]-[A-Za-z0-9-]{10,}\b"), "[REDACTED SLACK TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED JWT]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{12,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|access[_-]?key|secret|token|passwd|password|pwd|client[_-]?secret)"
                r"[\"']?\s*[:=]\s*[\"']?)([^\s\"',;]{6,})"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(://[^/\s:@]+:)([^@\s/]{3,})(@)"), r"\1[REDACTED]\3"),
]


def redact(text: str) -> str:
    if not text:
        return text
    for rx, repl in _RULES:
        text = rx.sub(repl, text)
    return text


def contains_secret(text: str) -> bool:
    return bool(text) and redact(text) != text

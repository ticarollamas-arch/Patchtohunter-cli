"""Multi-provider AI client: priorities, several keys per provider, automatic
failover, key rotation on transient errors (429/5xx/timeouts, respecting
Retry-After), streaming, multimodal input, cost tracking, health checks.

Credentials: environment variables (comma-separated) or secrets.toml (chmod 600).
They are never printed, logged, or written to reports; keys are referred to by
position only ("chave #2"). Base URLs are configurable because providers change.
"""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from ..core.util import now_iso
from ..security.redact import redact

PROVIDERS: dict[str, dict] = {
    # Meta Model API (Muse), OpenAI-compatível. Padrão rápido/barato; Wonder é o complexo.
    "meta": {"base": "https://api.meta.ai/v1", "env": "MODEL_API_KEY",
             "env_aliases": ["META_MODEL_API_KEY"], "style": "openai",
             "label": "Meta Muse (Model API)", "default_model": "muse-spark-1.3",
             "models": ["muse-spark-1.3", "muse-wonder-1.0"], "keys_url": "https://dev.meta.ai",
             # Preço publicado do Wonder (US$/1M tokens); Spark: confira em dev.meta.ai.
             "pricing_usd_per_mtok": {"muse-wonder-1.0": {"input": 4.0, "cached_input": 0.20, "output": 20.0}}},
    "groq": {"base": "https://api.groq.com/openai/v1", "env": "GROQ_API_KEY", "style": "openai"},
    "gemini": {"base": "https://generativelanguage.googleapis.com/v1beta/openai", "env": "GEMINI_API_KEY",
               "style": "openai"},
    "openrouter": {"base": "https://openrouter.ai/api/v1", "env": "OPENROUTER_API_KEY", "style": "openai"},
    "cerebras": {"base": "https://api.cerebras.ai/v1", "env": "CEREBRAS_API_KEY", "style": "openai"},
    "sambanova": {"base": "https://api.sambanova.ai/v1", "env": "SAMBANOVA_API_KEY", "style": "openai"},
    "mistral": {"base": "https://api.mistral.ai/v1", "env": "MISTRAL_API_KEY", "style": "openai"},
    # NVIDIA Nemotron: endpoint gratuito de prototipagem p/ triagem; Muse pago p/ análise pesada.
    "nvidia": {"base": "https://integrate.api.nvidia.com/v1", "env": "NVIDIA_API_KEY", "style": "openai",
               "label": "NVIDIA Nemotron (NIM, triagem gratuita)",
               "default_model": "nvidia/nemotron-3-ultra-550b-a55b",
               "models": ["nvidia/nemotron-3-ultra-550b-a55b",
                          "nvidia/nemotron-3.5-lightning-30b-a3b"],
               "keys_url": "https://build.nvidia.com/nvidia/nemotron-3-ultra-550b-a55b",
               "free_triage": True,
               "pricing_usd_per_mtok": {"nvidia/nemotron-3-ultra-550b-a55b": {"input": 0.0, "output": 0.0}}},
    "deepseek": {"base": "https://api.deepseek.com/v1", "env": "DEEPSEEK_API_KEY", "style": "openai"},
    "github": {"base": "https://models.github.ai/inference", "env": "GITHUB_MODELS_TOKEN", "style": "openai",
               "models_url": "https://models.github.ai/catalog/models"},
    "huggingface": {"base": "https://router.huggingface.co/v1", "env": "HF_TOKEN", "style": "openai"},
    "openai": {"base": "https://api.openai.com/v1", "env": "OPENAI_API_KEY", "style": "openai"},
    "anthropic": {"base": "https://api.anthropic.com/v1", "env": "ANTHROPIC_API_KEY", "style": "anthropic"},
    "local": {"base": "http://127.0.0.1:11434/v1", "env": "", "style": "openai", "local": True},
}
TRANSIENT = {408, 409, 425, 429, 500, 502, 503, 504, 529}
# Nome alternativo aceito; o canônico interno é "meta".
PROVIDER_ALIASES = {"muse": "meta", "nemotron": "nvidia"}


def canonical_provider(name: str) -> str:
    return PROVIDER_ALIASES.get(str(name), str(name))
PREFERRED = ("nemotron-3-ultra", "nemotron", "muse-spark", "muse", "llama", "qwen", "gemini", "mistral", "deepseek", "gpt", "claude", "gemma", "phi")


class ProviderError(Exception):
    def __init__(self, msg: str, status: int | None = None, retry_after: float = 0.0):
        super().__init__(msg)
        self.status, self.retry_after = status, retry_after


@dataclass
class Account:
    provider: str
    key_index: int
    key: str
    base: str
    style: str
    model: str
    local: bool


class AIClient:
    def __init__(self, cfg, db=None, opener=None):
        self.cfg, self.db = cfg, db
        self._open = opener or self._urlopen
        self.bad_keys: set[tuple[str, int]] = set()
        self.cooldown: dict[tuple[str, int], float] = {}
        self.last_used: dict = {}
        self.session_usage = {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0, "cost_usd": 0.0}

    # ---------------------------------------------------------------- config
    def meta(self, name: str) -> dict:
        name = canonical_provider(name)
        m = dict(PROVIDERS.get(name, {"style": "openai", "env": "", "base": ""}))
        pc = self.cfg.provider_cfg(name)
        if pc.get("base_url"):
            m["base"] = pc["base_url"]
        return m

    def configured(self) -> list[str]:
        out = []
        for name in [canonical_provider(n) for n in self.cfg.get("providers.priority", list(PROVIDERS))]:
            pc = self.cfg.provider_cfg(name)
            if pc.get("enabled") is False:
                continue
            m = self.meta(name)
            if m.get("local"):
                if pc.get("enabled"):
                    out.append(name)
            elif self.cfg.keys_for(name, m.get("env"), m.get("env_aliases", ())):
                out.append(name)
        active = canonical_provider(self.cfg.get("providers.active") or "")
        if active in out:
            out.remove(active)
            out.insert(0, active)
        return out

    def available(self) -> bool:
        return not self.cfg.get("osph.offline") and bool(self.configured())

    def is_external(self, name: str) -> bool:
        return not self.meta(name).get("local")

    def accounts(self, only: list[str] | None = None) -> list[Account]:
        accs = []
        for name in [canonical_provider(n) for n in only] if only else self.configured():
            m = self.meta(name)
            model = self.cfg.provider_cfg(name).get("model", "")
            keys = [""] if m.get("local") else self.cfg.keys_for(name, m.get("env"), m.get("env_aliases", ()))
            for i, k in enumerate(keys, 1):
                if (name, i) in self.bad_keys or self.cooldown.get((name, i), 0) > time.time():
                    continue
                accs.append(Account(name, i, k, m["base"].rstrip("/"), m["style"], model, bool(m.get("local"))))
        return accs

    # ---------------------------------------------------------------- http
    @staticmethod
    def _urlopen(req, timeout):
        ctx = ssl.create_default_context()
        return urllib.request.urlopen(req, timeout=timeout, context=ctx)

    def _headers(self, acc: Account) -> dict:
        h = {"Content-Type": "application/json", "User-Agent": "OSPH/1.0"}
        if acc.style == "anthropic":
            h.update({"x-api-key": acc.key, "anthropic-version": "2023-06-01"})
        elif acc.key:
            h["Authorization"] = f"Bearer {acc.key}"
        if acc.provider == "openrouter":
            h.update({"HTTP-Referer": "https://cyberhuntlab.com.br", "X-Title": "OpenSource Patch Hunter"})
        return h

    def _request(self, acc: Account, path: str, body: dict | None, timeout: int, stream: bool = False):
        url = (self.meta(acc.provider).get("models_url") if path == "/models" and
               self.meta(acc.provider).get("models_url") else acc.base + path)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self._headers(acc), method="POST" if data else "GET")
        try:
            return self._open(req, timeout)
        except urllib.error.HTTPError as e:
            ra = 0.0
            try:
                ra = float(e.headers.get("Retry-After", 0) or 0)
            except (TypeError, ValueError):
                ra = 0.0
            detail = ""
            try:
                detail = e.read(600).decode(errors="replace")
            except Exception:  # noqa: BLE001
                pass
            safe = redact(detail)
            if acc.key:
                safe = safe.replace(acc.key, "[chave removida]")  # servidor pode ecoar a chave
            raise ProviderError(f"HTTP {e.code}: {safe[:300]}", e.code, ra) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ProviderError(f"conexão: {type(e).__name__}: {redact(str(getattr(e, 'reason', e)))[:160]}", None) from None

    # ---------------------------------------------------------------- models / health
    def list_models(self, name: str) -> list[str]:
        name = canonical_provider(name)
        accs = self.accounts([name])
        if not accs:
            raise ProviderError("sem chave configurada")
        with self._request(accs[0], "/models", None, 20) as r:
            data = json.loads(r.read().decode())
        items = data.get("data", data) if isinstance(data, dict) else data
        return sorted({(m.get("id") or m.get("name")) for m in items if isinstance(m, dict) and (m.get("id") or m.get("name"))})

    def pick_model(self, acc: Account) -> str:
        if acc.model:
            return acc.model
        default = self.meta(acc.provider).get("default_model")
        if default:
            return default          # sem chamada de rede só para escolher modelo
        cache = self.cfg.provider_cfg(acc.provider).get("_auto_model")
        if cache:
            return cache
        try:
            models = self.list_models(acc.provider)
        except ProviderError:
            return ""
        chat = [m for m in models if not any(x in m.lower() for x in ("embed", "whisper", "tts", "guard", "image",
                                                                       "audio", "rerank", "moderation"))]
        if self.cfg.get("providers.prefer_free", True):
            free = [m for m in chat if "free" in m.lower()]
            chat = free + [m for m in chat if m not in free]
        for pref in PREFERRED:
            for m in chat:
                if pref in m.lower():
                    self.cfg.provider_cfg(acc.provider)["_auto_model"] = m
                    return m
        return chat[0] if chat else ""

    def health(self) -> list[dict]:
        out = []
        for name in self.cfg.get("providers.priority", list(PROVIDERS)):
            m = self.meta(name)
            keys = self.cfg.keys_for(name, m.get("env"), m.get("env_aliases", ())) if not m.get("local") else [""]
            pc = self.cfg.provider_cfg(name)
            if not keys or (m.get("local") and not pc.get("enabled")):
                out.append({"provider": name, "status": "não configurado"})
                continue
            for i, k in enumerate(keys, 1):
                acc = Account(name, i, k, m["base"].rstrip("/"), m["style"], pc.get("model", ""), bool(m.get("local")))
                t0 = time.time()
                try:
                    with self._request(acc, "/models", None, 15) as r:
                        data = json.loads(r.read().decode())
                    n = len(data.get("data", data) if isinstance(data, dict) else data)
                    out.append({"provider": name, "key": f"chave #{i}", "status": "ok",
                                "latency_ms": int((time.time() - t0) * 1000), "models": n,
                                "model": pc.get("model") or "(automático)",
                                "note": "catálogo consultado; inferência não testada"})
                except ProviderError as e:
                    out.append({"provider": name, "key": f"chave #{i}", "status": f"falha ({e})"})
        return out

    # ---------------------------------------------------------------- budget
    def _budget_ok(self) -> tuple[bool, str]:
        budget = float(self.cfg.get("providers.monthly_budget_usd", 0) or 0)
        if not budget or not self.db:
            return True, ""
        month = now_iso()[:7]
        r = self.db.query("SELECT COALESCE(SUM(cost_usd),0) s FROM ai_usage WHERE ts LIKE ?", (month + "%",))
        spent = float(r[0]["s"])
        return (spent < budget, f"orçamento mensal atingido (US$ {spent:.2f} de {budget:.2f})")

    def _record(self, acc: Account, model: str, usage: dict, ok: bool, err: str = "") -> float:
        pc = self.cfg.provider_cfg(acc.provider)
        pi, po = int(usage.get("prompt_tokens", 0) or 0), int(usage.get("completion_tokens", 0) or 0)
        price_in = float(pc.get("price_in_per_mtok", 0) or 0)
        price_out = float(pc.get("price_out_per_mtok", 0) or 0)
        if not price_in and not price_out:
            known = self.meta(acc.provider).get("pricing_usd_per_mtok", {}).get(model, {})
            price_in, price_out = float(known.get("input", 0)), float(known.get("output", 0))
        cost = pi / 1e6 * price_in + po / 1e6 * price_out
        self.session_usage["requests"] += 1
        self.session_usage["prompt_tokens"] += pi
        self.session_usage["completion_tokens"] += po
        self.session_usage["cost_usd"] += cost
        if self.db:
            self.db.execute("INSERT INTO ai_usage (ts, provider, model, prompt_tokens, completion_tokens, cost_usd,"
                            " ok, error) VALUES (?,?,?,?,?,?,?,?)", (now_iso(), acc.provider, model, pi, po, cost,
                                                                     int(ok), err[:300]))
        return cost

    # ---------------------------------------------------------------- completion
    @staticmethod
    def _trim(messages: list[dict], max_chars: int) -> list[dict]:
        def size(m):
            c = m.get("content")
            return len(c) if isinstance(c, str) else sum(len(p.get("text", "")) + 1000 for p in c)
        system = [m for m in messages if m["role"] == "system"]
        rest = [m for m in messages if m["role"] != "system"]
        total = sum(size(m) for m in system)
        kept = []
        for m in reversed(rest):
            if total + size(m) > max_chars and kept:
                break
            kept.append(m)
            total += size(m)
        return system + list(reversed(kept))

    def _body(self, acc: Account, model: str, messages: list[dict], max_tokens: int, stream: bool,
              images: list[dict] | None) -> dict:
        msgs = [dict(m) for m in messages]
        if images:
            last = next(i for i in range(len(msgs) - 1, -1, -1) if msgs[i]["role"] == "user")
            text = msgs[last]["content"]
            if acc.style == "anthropic":
                parts = [{"type": "image", "source": {"type": "base64", "media_type": im["mime"], "data": im["b64"]}}
                         for im in images] + [{"type": "text", "text": text}]
            else:
                parts = [{"type": "text", "text": text}] + [
                    {"type": "image_url", "image_url": {"url": f"data:{im['mime']};base64,{im['b64']}"}} for im in images]
            msgs[last]["content"] = parts
        if acc.style == "anthropic":
            system = "\n\n".join(m["content"] for m in msgs if m["role"] == "system" and isinstance(m["content"], str))
            return {"model": model, "max_tokens": max_tokens, "stream": stream, "system": system,
                    "messages": [m for m in msgs if m["role"] != "system"]}
        return {"model": model, "messages": msgs, "max_tokens": max_tokens, "stream": stream, "temperature": 0.2}

    def _parse_stream(self, resp, style: str, on_token) -> tuple[str, dict]:
        text, usage = [], {}
        for raw in resp:
            line = raw.decode(errors="replace").strip()
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                break
            try:
                ev = json.loads(payload)
            except ValueError:
                continue
            if style == "anthropic":
                if ev.get("type") == "content_block_delta":
                    tok = ev.get("delta", {}).get("text", "")
                elif ev.get("type") == "message_delta":
                    usage["completion_tokens"] = ev.get("usage", {}).get("output_tokens", 0)
                    tok = ""
                elif ev.get("type") == "message_start":
                    usage["prompt_tokens"] = ev.get("message", {}).get("usage", {}).get("input_tokens", 0)
                    tok = ""
                else:
                    tok = ""
            else:
                ch = (ev.get("choices") or [{}])[0]
                tok = (ch.get("delta") or {}).get("content") or ""
                if ev.get("usage"):
                    usage = ev["usage"]
            if tok:
                text.append(tok)
                if on_token:
                    on_token(tok)
        return "".join(text), usage

    def complete(self, messages: list[dict], *, stream: bool = False, on_token=None, images: list[dict] | None = None,
                 max_tokens: int = 1800, timeout: int = 90, purpose: str = "chat", only: list[str] | None = None,
                 max_context_chars: int = 48_000) -> dict:
        if self.cfg.get("osph.offline"):
            return {"ok": False, "error": "modo offline ativo"}
        ok, why = self._budget_ok()
        if not ok:
            return {"ok": False, "error": why}
        cap = int(self.cfg.get("providers.max_tokens_per_call", 0) or 0)
        if cap:
            max_tokens = max(1, min(int(max_tokens), cap))
        messages = self._trim(messages, max_context_chars)
        errors = []
        for acc in self.accounts(only):
            model = self.pick_model(acc)
            if not model:
                errors.append(f"{acc.provider}: modelo não definido (use /model)")
                continue
            body = self._body(acc, model, messages, max_tokens, stream, images)
            path = "/messages" if acc.style == "anthropic" else "/chat/completions"
            if stream and acc.style != "anthropic":
                body["stream_options"] = {"include_usage": True}
            for attempt in range(2):
                try:
                    with self._request(acc, path, body, timeout, stream) as r:
                        if stream:
                            text, usage = self._parse_stream(r, acc.style, on_token)
                        else:
                            data = json.loads(r.read().decode())
                            if acc.style == "anthropic":
                                text = "".join(b.get("text", "") for b in data.get("content", []))
                                u = data.get("usage", {})
                                usage = {"prompt_tokens": u.get("input_tokens", 0),
                                         "completion_tokens": u.get("output_tokens", 0)}
                            else:
                                text = data["choices"][0]["message"].get("content") or ""
                                usage = data.get("usage", {})
                    cost = self._record(acc, model, usage, True)
                    self.last_used = {"provider": acc.provider, "model": model, "key": f"chave #{acc.key_index}",
                                      "ts": now_iso(), "verified": True}
                    return {"ok": True, "text": text, "provider": acc.provider, "model": model, "usage": usage,
                            "cost_usd": cost, "errors": errors}
                except ProviderError as e:
                    self._record(acc, model, {}, False, str(e))
                    errors.append(f"{acc.provider} chave #{acc.key_index}: {e}")
                    if e.status in (401, 403):
                        self.bad_keys.add((acc.provider, acc.key_index))
                        break
                    if e.status == 400 and images and any(w in str(e).lower() for w in ("image", "vision", "multimodal")):
                        return {"ok": False, "error": f"{acc.provider}/{model} não aceita imagens: {e}",
                                "unsupported_image": True, "errors": errors}
                    if e.status in TRANSIENT or e.status is None:
                        wait = min(e.retry_after or (1.5 if e.status == 429 else 0.5), 20)
                        if e.status == 429:
                            self.cooldown[(acc.provider, acc.key_index)] = time.time() + max(wait, 5)
                            break             # rotate to the next key / provider
                        if attempt == 0:
                            time.sleep(wait)
                            continue
                    break
        tried = "; ".join(redact(str(e))[:220] for e in errors) or "nenhum provedor configurado"
        return {"ok": False,
                "error": f"nenhum provedor respondeu (failover tentado: {tried})",
                "errors": [redact(str(e))[:300] for e in errors]}

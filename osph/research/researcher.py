"""Authorized-program researcher: matches the catalogue, then re-verifies the
official pages live (when network research is authorized). Nothing is invented:
fields the official source does not confirm are reported as such."""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from ..core.util import norm, now_iso, today
from . import http
from .registry import (GENERIC_OSS, PATCH_REWARDS_ORG_ONLY, PATCH_REWARDS_TIER1, PROGRAMS, TYPE_PT,
                       VERIFIED_ON)


def in_patch_rewards_tier1(project: dict | None) -> bool:
    if not project:
        return False
    repo = norm(project.get("repository") or project.get("name") or "")
    org = norm(project.get("organization") or "")
    if (org, repo) in PATCH_REWARDS_ORG_ONLY:
        return True
    ambiguous = {r for _, r in PATCH_REWARDS_ORG_ONLY}
    return repo in PATCH_REWARDS_TIER1 and repo not in ambiguous

SIGNALS = {
    "paused": r"(?i)\b(paused|pausad[oa]|not accepting|no longer accept|temporarily (closed|suspended)|suspend)",
    "ai_policy": r"(?i)(\bAI\b|artificial intelligence|LLM|machine[- ]generated|AI[- ]generated|automated tools)",
    "reward": r"(?i)(\$\s?\d[\d,.]*|USD|reward amount|bounty (amount|table)|payout)",
    "scope": r"(?i)(in[- ]scope|out[- ]of[- ]scope|eligible|qualifying)",
    "disclosure": r"(?i)(disclos|embargo|coordinated)",
}


GENERIC_KW = {"patch reward", "patch rewards", "recompensa por patch", "recompensam correc", "correcoes de seguranca",
              "google"}


def match_programs(query: str = "", project: dict | None = None) -> list[dict]:
    q = norm(query)
    org = norm((project or {}).get("organization", ""))
    module = norm((project or {}).get("module", ""))
    out = []
    for p in PROGRAMS:
        score = 0
        if org and org in p["match"]["orgs"]:
            score += 10
        if p["key"] == "google-patch-rewards" and in_patch_rewards_tier1(project):
            score += 12
        for kw in p["match"]["keywords"]:
            if kw and (kw in q or kw in module):
                score += 3
        if score:
            out.append((score, p))
    generic = any(k in q for k in ("empresas", "programas", "programa", "recompens", "patch reward", "bounty",
                                   "pagam", "quem paga", "open source"))
    out.sort(key=lambda x: -x[0])
    ranked = [p for _, p in out]
    specific = any(score >= 3 and any(kw in q for kw in p["match"]["keywords"] if kw not in GENERIC_KW)
                   for score, p in out)
    if generic and not org and not specific:
        ranked += [p for p in PROGRAMS if p not in ranked]     # broad question → whole catalogue
    return ranked


def _snippets(text: str, rx: str, n: int = 3, width: int = 220) -> list[str]:
    res = []
    for m in re.finditer(rx, text):
        s = max(0, m.start() - width // 2)
        frag = text[s:s + width].replace("\n", " ").strip()
        if frag and frag not in res:
            res.append(frag)
        if len(res) >= n:
            break
    return res


def verify_live(program: dict, db=None, max_age_h: int = 24, fetcher=http.fetch) -> dict:
    url = program.get("rules_url") or program.get("official_url")
    if not url:
        return {"ok": False, "note": "sem URL oficial", "verified_at": None}
    key = f"program:{program['key']}"
    if db is not None:
        fetched, cached = db.cache_get(key)
        if cached and fetched:
            try:
                age = datetime.fromisoformat(fetched).timestamp()
                if datetime.now().timestamp() - age < max_age_h * 3600:
                    cached["from_cache"] = True
                    return cached
            except ValueError:
                pass
    try:
        status, ctype, raw = fetcher(url)
        text = http.html_to_text(raw) if "html" in ctype or raw.lstrip().startswith("<") else raw
        res = {"ok": True, "http_status": status, "url": url, "title": http.page_title(raw),
               "verified_at": now_iso(), "chars": len(text),
               "signals": {k: _snippets(text, rx) for k, rx in SIGNALS.items()}}
        res["paused_signal"] = bool(res["signals"]["paused"])
    except http.FetchError as e:
        res = {"ok": False, "url": url, "error": str(e), "verified_at": now_iso()}
    if db is not None and res.get("ok"):
        db.cache_put(key, res)
    return res


def patch_rewards_scope(project_name: str, fetcher=http.fetch) -> dict:
    url = PROGRAMS[0]["scope_url"]
    try:
        _, _, text = fetcher(url)
    except http.FetchError as e:
        return {"checked": False, "url": url, "error": str(e)}
    name = norm(project_name)
    hits = [ln.strip() for ln in text.splitlines() if name and name in norm(ln)]
    return {"checked": True, "url": url, "verified_at": now_iso(), "project": project_name,
            "listed_in_tier1": bool(hits), "matching_lines": hits[:10],
            "note": "Tier 2 (projetos integrados ao OSS-Fuzz) não é verificado por esta consulta."}


def research(query: str = "", project: dict | None = None, db=None, allow_network: bool = False,
             fetcher=http.fetch) -> dict:
    progs = match_programs(query, project)
    results = []
    for p in progs:
        entry = {k: v for k, v in p.items() if k != "match"}
        entry["type_pt"] = TYPE_PT[p["type"]]
        entry["catalog_verified_on"] = VERIFIED_ON
        entry["live"] = verify_live(p, db, fetcher=fetcher) if allow_network else \
            {"ok": False, "note": "verificação ao vivo não autorizada nesta sessão", "verified_at": None}
        results.append(entry)
    pr_scope = None
    name = (project or {}).get("repository") or (project or {}).get("name") or ""
    if allow_network and name and any(r["key"] == "google-patch-rewards" for r in results):
        pr_scope = patch_rewards_scope(name, fetcher=fetcher)
    if not results:
        g = dict(GENERIC_OSS)
        g["type_pt"] = TYPE_PT[g["type"]]
        g["live"] = {"ok": False, "note": "sem programa oficial identificado"}
        results.append(g)
    return {"query": query, "date": today(), "programs": results, "patch_rewards_scope": pr_scope,
            "network": allow_network}


def _f(v) -> str:
    return v if v else "não confirmado na fonte consultada"


def render(res: dict, brief: bool = False) -> str:
    lines = []
    for p in res["programs"]:
        live = p.get("live", {})
        if live.get("ok"):
            lv = f"verificado ao vivo em {live['verified_at']} (HTTP {live.get('http_status')})"
            if live.get("paused_signal"):
                lv += " — a página contém sinal de PAUSA: " + live["signals"]["paused"][0][:160]
        else:
            lv = f"não verificado ao vivo agora ({live.get('error') or live.get('note')}); " \
                 f"catálogo verificado em {p.get('catalog_verified_on', VERIFIED_ON)}"
        lines.append(f"### {p['company']} — {p['program']}  [{p['type_pt']}]")
        lines.append(f"- Link oficial: {_f(p.get('official_url'))}")
        if brief:
            lines.append(f"- Situação: {_f(p.get('status'))}")
            lines.append(f"- Recompensa: {_f(p.get('reward'))}")
            lines.append(f"- Verificação: {lv}\n")
            continue
        lines += [f"- Regras: {_f(p.get('rules_url'))}",
                  f"- Repositórios elegíveis: {_f(p.get('eligible_repos'))}",
                  f"- Escopo autorizado: {_f(p.get('scope'))}",
                  f"- Escopo proibido: {_f(p.get('forbidden'))}",
                  f"- Critérios de recompensa: {_f(p.get('reward'))}",
                  f"- Requisitos técnicos: {_f(p.get('technical_requirements'))}",
                  f"- Regras de divulgação: {_f(p.get('disclosure'))}",
                  f"- Política de uso de IA: {_f(p.get('ai_policy'))}"
                  + (f" (trechos encontrados na página: {live['signals']['ai_policy'][0][:140]})"
                     if live.get("ok") and live["signals"].get("ai_policy") else ""),
                  f"- Submissão: {_f(p.get('submission'))}",
                  f"- Situação: {_f(p.get('status'))}",
                  f"- Última verificação: {lv}\n"]
    pr = res.get("patch_rewards_scope")
    if pr:
        if pr.get("checked"):
            lines.append(f"**Escopo Tier 1 do Patch Rewards** ({pr['url']}, {pr['verified_at']}): "
                         + (f"`{pr['project']}` aparece na lista: {pr['matching_lines'][:3]}" if pr["listed_in_tier1"]
                            else f"`{pr['project']}` NÃO aparece na lista Tier 1.") + f" {pr['note']}")
        else:
            lines.append(f"Não consegui consultar a lista de escopo do Patch Rewards ({pr.get('error')}).")
    lines.append("\n_Não presumo recompensa nem aceitação: confirme sempre nas regras oficiais antes de submeter._")
    return "\n".join(lines)

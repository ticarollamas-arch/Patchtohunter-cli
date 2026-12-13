"""Duplicate research. Compares ROOT CAUSE signals (file, function, CWE/class,
sink, fix shape) — keyword overlap alone is reported as weak similarity.

Sources: local git history (offline), GitHub issues/PRs (search API), GitHub
Security Advisories, OSV, NVD. Each source reports whether it actually ran.
"""
from __future__ import annotations

import json
import re
import subprocess
import urllib.parse
from pathlib import Path

from ..core.util import norm, now_iso
from . import http

NO_DUP = ("Nenhuma duplicata pública correspondente foi localizada nas fontes consultadas. "
          "A existência de reportes privados anteriores não pode ser descartada.")

CATEGORY_TERMS = {
    "path-traversal": ["path traversal", "directory traversal", "../", "symlink", "escape", "cwe-22"],
    "command-injection": ["command injection", "shell injection", "cwe-78"],
    "deserialization": ["deserializ", "pickle", "unmarshal", "cwe-502"],
    "sql-injection": ["sql injection", "cwe-89"],
    "race": ["race condition", "toctou", "time-of-check", "cwe-367"],
    "tls": ["tls", "certificate verification", "insecureskipverify", "cwe-295"],
    "credential-exposure": ["credential", "token leak", "logged", "cwe-532"],
    "credentials": ["hardcoded", "credential", "secret", "cwe-798"],
    "memory": ["overflow", "out-of-bounds", "use-after-free", "memory corruption"],
    "permissions": ["permission", "world-writable", "chmod", "cwe-732"],
    "container": ["privileged", "container escape", "hostpath"],
    "ssrf": ["ssrf", "server-side request", "cwe-918"],
    "code-execution": ["code execution", "eval", "cwe-95"],
}
ECOSYSTEM = {"Go": "Go", "Python": "PyPI", "JavaScript": "npm", "TypeScript": "npm", "Rust": "crates.io",
             "Ruby": "RubyGems", "PHP": "Packagist", "Java": "Maven", "Kotlin": "Maven", "C#": "NuGet"}


def score_candidate(text: str, finding: dict, project: dict) -> tuple[int, list[str], bool]:
    t = norm(text)
    reasons, structural = [], 0
    s = 0
    fpath = finding.get("file", "")
    base = Path(fpath).name.lower()
    if fpath and norm(fpath) in t:
        s += 4; structural += 1; reasons.append(f"cita o arquivo {fpath}")
    elif base and len(base) > 4 and base in t:
        s += 3; structural += 1; reasons.append(f"cita {base}")
    fn = (finding.get("function") or "").lower()
    if fn and len(fn) > 3 and re.search(rf"\b{re.escape(fn)}\b", t):
        s += 3; structural += 1; reasons.append(f"cita a função {fn}()")
    cwe = (finding.get("cwe") or "").lower()
    if cwe and cwe in t:
        s += 2; reasons.append(f"mesma classe {cwe.upper()}")
    for term in CATEGORY_TERMS.get(finding.get("category", ""), []):
        if term in t:
            s += 1; reasons.append(f"termo '{term}'")
            break
    comp = norm(project.get("repository") or project.get("name") or "")
    if comp and comp in t:
        s += 1
    keyword_only = structural == 0
    return s, reasons, keyword_only


def git_history(root: Path, finding: dict, limit: int = 400) -> dict:
    if not (Path(root) / ".git").exists():
        return {"source": "git_history", "ran": False, "note": "não é repositório git"}
    try:
        r = subprocess.run(["git", "-C", str(root), "log", "--all", f"-n{limit}", "--format=%H\x1f%ad\x1f%s",
                            "--date=short", "--", finding.get("file", ".")], capture_output=True, text=True,
                           timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"source": "git_history", "ran": False, "note": str(e)}
    cands = []
    sec = re.compile(r"(?i)(secur|cve|vuln|travers|sanitiz|escape|inject|race|toctou|symlink|permission|auth|fix)")
    for line in r.stdout.splitlines():
        sha, date, subj = (line.split("\x1f") + ["", "", ""])[:3]
        if sec.search(subj):
            sc, reasons, kw = score_candidate(subj, finding, {})
            cands.append({"source": "git", "id": sha[:12], "date": date, "title": subj, "score": sc + 1,
                          "reasons": reasons + ["commit de segurança no mesmo arquivo"], "keyword_only": kw})
    return {"source": "git_history", "ran": True, "candidates": cands[:15], "commits_scanned": len(r.stdout.splitlines())}


def _gh_headers(token: str) -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def github_search(org: str, repo: str, finding: dict, token: str = "", fetcher=http.fetch,
                  api: str = "https://api.github.com") -> dict:
    if not (org and repo):
        return {"source": "github_issues_prs", "ran": False, "note": "repositório GitHub não identificado"}
    terms = [finding.get("function") or "", Path(finding.get("file", "")).name]
    terms = [t for t in terms if t and len(t) > 3][:2]
    cat_terms = CATEGORY_TERMS.get(finding.get("category", ""), [])[:1]
    q = f"repo:{org}/{repo} " + " ".join(f'"{t}"' for t in terms + cat_terms)
    url = f"{api}/search/issues?q={urllib.parse.quote(q)}&per_page=30"
    try:
        _, _, text = fetcher(url, headers=_gh_headers(token))
        data = json.loads(text)
    except (http.FetchError, ValueError) as e:
        return {"source": "github_issues_prs", "ran": False, "query": q, "note": str(e)}
    cands = []
    for it in data.get("items", []):
        body = f"{it.get('title', '')}\n{(it.get('body') or '')[:4000]}"
        sc, reasons, kw = score_candidate(body, finding, {"repository": repo})
        cands.append({"source": "pull_request" if it.get("pull_request") else "issue", "id": it.get("number"),
                      "url": it.get("html_url"), "title": it.get("title"), "state": it.get("state"),
                      "score": sc, "reasons": reasons, "keyword_only": kw})
    return {"source": "github_issues_prs", "ran": True, "query": q, "total": data.get("total_count", 0),
            "candidates": cands}


def ghsa_search(org: str, repo: str, finding: dict, token: str = "", fetcher=http.fetch,
                api: str = "https://api.github.com") -> dict:
    if not (org and repo):
        return {"source": "github_advisories", "ran": False, "note": "repositório GitHub não identificado"}
    url = f"{api}/repos/{org}/{repo}/security-advisories?per_page=50&state=published"
    try:
        _, _, text = fetcher(url, headers=_gh_headers(token))
        data = json.loads(text)
    except (http.FetchError, ValueError) as e:
        return {"source": "github_advisories", "ran": False, "note": str(e)}
    cands = []
    for adv in data if isinstance(data, list) else []:
        body = f"{adv.get('summary', '')}\n{(adv.get('description') or '')[:4000]}"
        sc, reasons, kw = score_candidate(body, finding, {"repository": repo})
        cands.append({"source": "ghsa", "id": adv.get("ghsa_id"), "url": adv.get("html_url"),
                      "title": adv.get("summary"), "cve": adv.get("cve_id"), "score": sc, "reasons": reasons,
                      "keyword_only": kw})
    return {"source": "github_advisories", "ran": True, "candidates": cands}


def osv_search(module: str, language: str, finding: dict, fetcher=http.fetch,
               api: str = "https://api.osv.dev") -> dict:
    eco = ECOSYSTEM.get(language)
    if not (module and eco):
        return {"source": "osv", "ran": False, "note": "pacote/ecossistema não identificado"}
    body = json.dumps({"package": {"name": module, "ecosystem": eco}}).encode()
    try:
        _, _, text = fetcher(f"{api}/v1/query", data=body, headers={"Content-Type": "application/json"},
                             method="POST")
        data = json.loads(text)
    except (http.FetchError, ValueError) as e:
        return {"source": "osv", "ran": False, "note": str(e)}
    cands = []
    for v in data.get("vulns", []):
        txt = f"{v.get('summary', '')}\n{(v.get('details') or '')[:4000]}"
        sc, reasons, kw = score_candidate(txt, finding, {"name": module})
        cands.append({"source": "osv", "id": v.get("id"), "aliases": v.get("aliases", []),
                      "title": v.get("summary"), "score": sc, "reasons": reasons, "keyword_only": kw})
    return {"source": "osv", "ran": True, "package": module, "ecosystem": eco, "candidates": cands}


def nvd_search(project: str, finding: dict, fetcher=http.fetch,
               api: str = "https://services.nvd.nist.gov") -> dict:
    if not project:
        return {"source": "nvd", "ran": False, "note": "projeto não identificado"}
    kw = f"{project} {CATEGORY_TERMS.get(finding.get('category', ''), [''])[0]}".strip()
    url = f"{api}/rest/json/cves/2.0?keywordSearch={urllib.parse.quote(kw)}&resultsPerPage=30"
    try:
        _, _, text = fetcher(url, timeout=25)
        data = json.loads(text)
    except (http.FetchError, ValueError) as e:
        return {"source": "nvd", "ran": False, "note": str(e)}
    cands = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        desc = " ".join(d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en")
        sc, reasons, kwo = score_candidate(desc, finding, {"name": project})
        cands.append({"source": "nvd", "id": cve.get("id"), "title": desc[:200], "score": sc, "reasons": reasons,
                      "keyword_only": kwo})
    return {"source": "nvd", "ran": True, "query": kw, "candidates": cands}


def search(finding: dict, project: dict, root: Path | None = None, allow_network: bool = False,
           token: str = "", fetcher=http.fetch, apis: dict | None = None) -> dict:
    apis = apis or {}
    results = []
    if root:
        results.append(git_history(Path(root), finding))
    if allow_network:
        org, repo = project.get("organization", ""), project.get("repository", "")
        gh = apis.get("github", "https://api.github.com")
        results.append(github_search(org, repo, finding, token, fetcher, gh))
        results.append(ghsa_search(org, repo, finding, token, fetcher, gh))
        results.append(osv_search(project.get("module", ""), finding.get("language", ""), finding, fetcher,
                                  apis.get("osv", "https://api.osv.dev")))
        results.append(nvd_search(project.get("repository") or project.get("name", ""), finding, fetcher,
                                  apis.get("nvd", "https://services.nvd.nist.gov")))
    else:
        results.append({"source": "online (GitHub/GHSA/OSV/NVD)", "ran": False,
                        "note": "consultas online não autorizadas nesta sessão"})
    cands = [c for r in results for c in r.get("candidates", [])]
    strong = [c for c in cands if c["score"] >= 6 and not c["keyword_only"]]
    weak = [c for c in cands if c not in strong and c["score"] >= 3]
    strong.sort(key=lambda c: -c["score"])
    weak.sort(key=lambda c: -c["score"])
    ran = [r["source"] for r in results if r.get("ran")]
    if strong:
        verdict = "POSSÍVEL DUPLICATA — revisar manualmente: causa raiz/componente coincidem em fontes públicas."
    elif ran:
        verdict = NO_DUP
    else:
        verdict = "Pesquisa de duplicatas não executada (nenhuma fonte disponível/autorizada)."
    return {"checked_at": now_iso(), "finding": {k: finding.get(k) for k in ("id", "title", "file", "line",
                                                                                "function", "cwe", "category")},
            "sources": results, "sources_ran": ran, "strong_matches": strong[:10], "weak_matches": weak[:10],
            "verdict": verdict,
            "method": "Comparação de causa raiz: arquivo, função, classe CWE, termos do sink. "
                      "Coincidência só de palavra-chave é marcada como fraca."}

"""Report and artifact writer. Main reports are Markdown saved with .txt extension.
Only artifacts for activities that actually happened are written."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from .. import ORGANIZATION, RESEARCHER
from ..core import paths
from ..core.util import atomic_write, dumps, now_iso, sha256_file, slug
from ..evidence.model import INSUFFICIENT, RANK, STATE_PT
from ..method import (apply_ranking, freeze_displayed, noise_findings, poc_comparison,
                      top_hypotheses, training_prompt, verdict as send_verdict)
from ..security.redact import redact

SECTIONS = [
    ("Executive Summary", "Resumo Executivo"), ("Affected Project", "Projeto Afetado"),
    ("Authorized Scope", "Escopo Autorizado"), ("Affected Version", "Versão Afetada"),
    ("Commit SHA", "Commit SHA"), ("Vulnerability Classification", "Classificação da Vulnerabilidade"),
    ("CWE", "CWE"), ("Severity Assessment", "Avaliação de Severidade"),
    ("Technical Root Cause", "Causa Raiz Técnica"), ("Affected Files and Functions", "Arquivos e Funções Afetados"),
    ("Code References", "Referências de Código"), ("Security Boundary", "Fronteira de Segurança"),
    ("Preconditions", "Pré-condições"), ("Expected Behavior", "Comportamento Esperado"),
    ("Observed Behavior", "Comportamento Observado"), ("Controlled Reproduction", "Reprodução Controlada"),
    ("Regression Test", "Teste de Regressão"), ("Demonstrated Security Impact", "Impacto de Segurança Demonstrado"),
    ("Evidence", "Evidências"), ("Proposed Patch", "Patch Proposto"),
    ("Before and After Validation", "Validação Antes e Depois"), ("Compatibility Analysis", "Análise de Compatibilidade"),
    ("Duplicate Research", "Pesquisa de Duplicatas"), ("Limitations", "Limitações"),
    ("Recommended Remediation", "Remediação Recomendada"), ("Responsible Disclosure", "Divulgação Responsável"),
]
BOUNDARY = {
    "path-traversal": ("Filesystem confinement: user-supplied names must stay inside the base directory.",
                       "Confinamento de sistema de arquivos: nomes fornecidos pelo usuário devem permanecer no diretório base."),
    "command-injection": ("Data/command separation: untrusted data must not be interpreted by a shell.",
                          "Separação dado/comando: dados não confiáveis não podem ser interpretados por um shell."),
    "code-execution": ("Data must never be evaluated as code.", "Dados nunca podem ser avaliados como código."),
    "deserialization": ("Untrusted bytes must not instantiate arbitrary objects.",
                        "Bytes não confiáveis não podem instanciar objetos arbitrários."),
    "race": ("The checked object must be the object used (atomic check-and-use).",
             "O objeto verificado deve ser o mesmo objeto usado (verificação e uso atômicos)."),
    "tls": ("Peer identity must be authenticated.", "A identidade do par deve ser autenticada."),
    "credentials": ("Secrets must not be exposed to lower-privileged readers.",
                    "Segredos não podem ser expostos a leitores com menos privilégio."),
    "credential-exposure": ("Secrets must not be exposed to lower-privileged readers.",
                            "Segredos não podem ser expostos a leitores com menos privilégio."),
    "container": ("Workloads must stay isolated from the host and other namespaces.",
                  "Workloads devem permanecer isolados do host e de outros namespaces."),
}


def report_dir(inv) -> Path:
    return paths.sub("reports") / slug(inv.project) / inv.id


def _t(en: bool, a: str, b: str) -> str:
    return a if en else b


def build_report(inv, lang: str = "en") -> str:
    en = lang == "en"
    _top = top_hypotheses(inv, (inv.stats.get("hunt_constraints") or {}).get("max_hypotheses") or 3)
    f = _top[0] if _top else None
    pi, sc, tests, patch, dup = inv.project_info, inv.scope, inv.tests, inv.patch, inv.duplicates
    confirmed = [x for x in inv.findings if x.reached("REPRODUCED")]
    hyps = [x for x in inv.findings if x.state in ("HYPOTHESIS", "STATIC_SUPPORTED", "UNVERIFIED")]
    title = _t(en, "Security Vulnerability Report", "Relatório de Vulnerabilidade de Segurança")
    S: dict[str, str] = {}
    na = _t(en, "NOT AVAILABLE", "NÃO DISPONÍVEL")
    notrun = _t(en, "NOT RUN", "NÃO EXECUTADO (NOT RUN)")

    if not f:
        S["Executive Summary"] = _t(en,
            f"No security hypothesis was produced for `{inv.project}` by the analyses performed. "
            "No vulnerability is confirmed. An investigation without confirmed findings is a valid result; it does "
            "not prove the code is secure.",
            f"Nenhuma hipótese de segurança foi produzida para `{inv.project}` pelas análises realizadas. "
            "Nenhuma vulnerabilidade foi confirmada. Uma investigação sem achados confirmados é um resultado válido; "
            "isso não prova que o código seja seguro.")
    else:
        status = f"**{f.state}** ({STATE_PT.get(f.state, '')})"
        S["Executive Summary"] = _t(en,
            f"Investigation `{inv.id}` of `{inv.project}`. Primary item: {f.title} at `{f.ref()}` ({f.cwe}), "
            f"evidence state {status}. {len(confirmed)} item(s) reproduced or beyond; {len(hyps)} hypothesis(es) "
            "remain unconfirmed. " + ("No vulnerability is confirmed. " if not confirmed else "") +
            "Hypotheses are not presented as confirmed vulnerabilities, and this is not claimed to be a novel issue "
            "without the duplicate-research caveats below.",
            f"Investigação `{inv.id}` de `{inv.project}`. Item principal: {f.title} em `{f.ref()}` ({f.cwe}), "
            f"estado de evidência {status}. {len(confirmed)} item(ns) reproduzido(s) ou além; {len(hyps)} hipótese(s) "
            "não confirmada(s). " + ("Nenhuma vulnerabilidade foi confirmada. " if not confirmed else "") +
            "Hipóteses não são apresentadas como vulnerabilidades confirmadas, e o ineditismo não é afirmado "
            "sem as ressalvas da pesquisa de duplicatas abaixo.")
    S["Affected Project"] = (f"- {_t(en, 'Name', 'Nome')}: {inv.project}\n- {_t(en, 'Repository', 'Repositório')}: "
                             f"{pi.get('remote') or inv.target}\n- {_t(en, 'Organization', 'Organização')}: "
                             f"{pi.get('organization') or na}\n- {_t(en, 'Languages', 'Linguagens')}: "
                             f"{', '.join(pi.get('languages', {}) or {}) or na}\n- Build: "
                             f"{', '.join((pi.get('build_systems') or {}).values()) or na}")
    prog = sc.get("program", {})
    ops = sc.get("operations", {})
    S["Authorized Scope"] = (f"- {_t(en, 'Program', 'Programa')}: {prog.get('name', na)} ({prog.get('type', '')}) "
                             f"{prog.get('url') or ''}\n- {_t(en, 'Program status', 'Situação do programa')}: "
                             f"{prog.get('status', na)}\n- {_t(en, 'Permitted', 'Permitido')}: "
                             f"{sc.get('permitted_scope', na)}\n"
                             + "\n".join(f"- {v['label']}: {v['state']}" for v in ops.values()) + "\n"
                             + "\n".join(f"- {r}" for r in sc.get("restrictions", [])))
    S["Affected Version"] = str(pi.get("version") or na)
    S["Commit SHA"] = f"`{pi.get('commit_sha') or na}` ({_t(en, 'branch', 'branch')}: {pi.get('branch') or na})"
    if f:
        S["Vulnerability Classification"] = f"{f.title} — {_t(en, 'category', 'categoria')} `{f.category}`, " \
                                            f"{_t(en, 'security area', 'área de segurança')}: {f.security_area}"
        S["CWE"] = f.cwe
        sev = f.severity or {}
        S["Severity Assessment"] = "\n".join([
            f"- {_t(en, 'Program scale', 'Escala do programa')}: {sev.get('scale', na)}",
            f"- {_t(en, 'Potential impact', 'Impacto potencial')}: {sev.get('potential_impact', f.potential_impact)}",
            f"- {_t(en, 'Demonstrated impact', 'Impacto demonstrado')}: {sev.get('demonstrated_impact', f.demonstrated_impact)}",
            f"- {_t(en, 'Prerequisites', 'Pré-requisitos')}: {'; '.join(sev.get('prerequisites', f.preconditions))}",
            f"- {_t(en, 'Limitations', 'Limitações')}: {'; '.join(sev.get('limitations', []))}",
            f"- {_t(en, 'Likelihood', 'Probabilidade')}: {sev.get('likelihood', na)}",
            f"- {_t(en, 'Suggested severity', 'Severidade sugerida')}: {sev.get('suggested_severity', na)}",
            f"- {_t(en, 'Officially assigned severity', 'Severidade oficialmente atribuída')}: "
            f"{sev.get('official_severity', 'NOT ASSIGNED')}"])
        rc = inv.review.get("root_cause") or {}
        S["Technical Root Cause"] = (rc.get("text") or (
            _t(en, "Static data-flow from source to sink:", "Fluxo estático da fonte ao sink:") + "\n" +
            "\n".join(f"  {i + 1}. [{s.get('role')}] `{s.get('file', f.file)}:{s.get('line')}` — `{s.get('code')}`"
                      for i, s in enumerate(f.flow)) if f.flow else INSUFFICIENT))
        S["Affected Files and Functions"] = f"- `{f.file}` — `{f.function or '?'}()`"
        refs = [f"- `{f.ref()}`: `{f.snippet}` (sha256 {f.snippet_sha256[:16]}…)"]
        refs += [f"- `{s.get('file', f.file)}:{s.get('line')}` ({s.get('role')}): `{s.get('code')}`" for s in f.flow]
        S["Code References"] = "\n".join(dict.fromkeys(refs))
        S["Security Boundary"] = BOUNDARY.get(f.category, (f"Security property related to {f.security_area}.",
                                                           f"Propriedade de segurança relacionada a {f.security_area}."))[0 if en else 1]
        S["Preconditions"] = "\n".join(f"- {p}" for p in (f.preconditions or
                                                          [_t(en, "Untrusted input reaches the sink (must be proven)",
                                                              "Entrada não confiável alcança o sink (a provar)")]))
        reg = patch.get("regression", {})
        S["Expected Behavior"] = reg.get("property") or BOUNDARY.get(f.category, ("", ""))[0 if en else 1] or na
        S["Observed Behavior"] = (reg.get("incorrect_behavior") + _t(en, " (observed in TEST_BEFORE)", " (observado em TEST_BEFORE)")
                                  if patch.get("before") == "FAIL" else
                                  _t(en, "Only static evidence is available; no runtime behavior was observed.",
                                     "Apenas evidência estática; nenhum comportamento em execução foi observado."))
        poc_lines = []
        for r in inv.poc_runs:
            poc_lines.append(
                f"- [{r.get('phase')}] {r.get('status')} exit={r.get('exit_code')} "
                f"cmd=`{r.get('cmd_str')}` cwd=`{r.get('cwd')}` commit=`{r.get('commit_sha') or na}` "
                f"started={r.get('started_at')} finished={r.get('finished_at')} "
                f"log_sha256={r.get('log_sha256')} marker_found={r.get('marker_found')}\n"
                f"  stdout: ```{(r.get('stdout') or '')[-2000:]}```\n"
                f"  stderr: ```{(r.get('stderr') or '')[-2000:]}```")
        S["Controlled Reproduction"] = (
            ("\n".join(poc_lines) + f"\n- {_t(en, 'Before/after', 'Antes/depois')}: {poc_comparison(inv)}")
            if poc_lines else
            (f"{_t(en, 'Local, synthetic data, isolated working copy', 'Local, dados sintéticos, cópia isolada')} "
             f"({patch.get('workspace', {}).get('method', '')}); "
             f"{_t(en, 'network isolated', 'rede isolada')}: "
             f"{(patch.get('before_raw') or {}).get('network_isolated', notrun)}; "
             f"BEFORE = {patch.get('before', notrun)}" if patch else
             notrun + _t(en, " — no local PoC was executed; do not claim reproduction.",
                         " — nenhuma PoC local foi executada; não afirmar reprodução.")))
        S["Regression Test"] = (f"- {_t(en, 'File', 'Arquivo')}: `{reg.get('path')}` ({reg.get('framework')})\n"
                                f"- {_t(en, 'Command', 'Comando')}: `{' '.join(reg.get('command') or [])}`\n"
                                f"- {_t(en, 'Property', 'Propriedade')}: {reg.get('property')}"
                                if reg.get("supported") else
                                (notrun + ("" if not reg else " — " + "; ".join(reg.get("notes", [])))))
        S["Demonstrated Security Impact"] = sev.get("demonstrated_impact", f.demonstrated_impact)
        evs = inv.evidence_by_ids(f.evidence_ids)
        S["Evidence"] = "\n".join(f"- `{e.id}` [{e.kind}] {'EXECUTED' if e.executed else 'recorded'} — "
                                  f"{e.summary}" + (f" (sha256 {e.sha256[:16]}…)" if e.sha256 else "") for e in evs) \
            or na
        S["Proposed Patch"] = (f"`SECURITY_FIX.patch` — {patch.get('fix', {}).get('rationale', '')} "
                               f"({_t(en, 'method', 'método')}: {patch.get('fix', {}).get('method', '')})"
                               if patch.get("patch_file") else
                               _t(en, "No patch was created.", "Nenhum patch foi criado."))
        S["Before and After Validation"] = (f"- BEFORE PATCH: **{patch.get('before', notrun)}**\n"
                                            f"- AFTER PATCH: **{patch.get('after', notrun)}**\n"
                                            f"- REGRESSION SUITE: **{patch.get('suite', notrun)}** "
                                            f"({_t(en, 'as observed', 'conforme observado')})\n"
                                            f"- {_t(en, 'Verdict', 'Veredito')}: {patch.get('verdict', notrun)}")
        S["Compatibility Analysis"] = "\n".join(f"- {n}" for n in patch.get("compatibility", {}).get("notes", [])) \
            or notrun
    else:
        for k, _ in SECTIONS[5:22]:
            S[k] = na
        S["Controlled Reproduction"] = notrun + _t(
            en, " — no local PoC was executed; do not claim reproduction.",
            " — nenhuma PoC local foi executada; não afirmar reprodução.")
        S["Regression Test"] = notrun
    if dup:
        S["Duplicate Research"] = (f"{dup.get('verdict')}\n\n{_t(en, 'Sources consulted', 'Fontes consultadas')}: "
                                   f"{', '.join(dup.get('sources_ran', [])) or notrun}\n"
                                   + "\n".join(f"- [{c['source']}] {c.get('id')} {c.get('title', '')[:120]} "
                                               f"(score {c['score']}: {', '.join(c['reasons'])})"
                                               for c in dup.get("strong_matches", []) + dup.get("weak_matches", [])[:5]))
    else:
        S["Duplicate Research"] = _t(en, "NOT RUN. Absence of known duplicates has not been checked.",
                                     "NÃO EXECUTADA. A ausência de duplicatas não foi verificada.")
    lim = list(dict.fromkeys(inv.limitations + patch.get("limitations", [])))
    lim += [_t(en, "Static analysis may produce false positives; reachability from an external attacker was not "
                   "proven unless stated.", "Análise estática pode gerar falsos positivos; alcançabilidade por "
                                            "atacante externo não foi provada salvo indicação."),
            _t(en, "Sandbox is OS-level (namespaces + rlimits), not a VM.",
               "O sandbox é de nível de SO (namespaces + rlimits), não uma VM.")]
    S["Limitations"] = "\n".join(f"- {x}" for x in lim)
    S["Recommended Remediation"] = (patch.get("fix", {}).get("rationale") if patch.get("fix") else
                                    _t(en, "Validate the hypothesis; if confirmed, apply a minimal fix at the root "
                                           "cause with a regression test in the native framework.",
                                       "Validar a hipótese; se confirmada, aplicar correção mínima na causa raiz "
                                       "com teste de regressão no framework nativo."))
    S["Responsible Disclosure"] = _t(en,
        "Report privately through the program/project channel first. Nothing was submitted, published or opened "
        "automatically by OSPH. Researcher decides when and where to submit.",
        "Reportar primeiro de forma privada pelo canal do programa/projeto. Nada foi submetido, publicado ou aberto "
        "automaticamente pelo OSPH. A pesquisadora decide quando e onde submeter.")
    ranked = apply_ranking(inv)
    v = send_verdict(inv, f)
    out = [f"# {title}\n", f"_{_t(en, 'Generated', 'Gerado em')}: {now_iso()} · OSPH 2.3_\n",
           f"## {_t(en, 'Send verdict (reputation gate)', 'Veredito de envio (proteção de reputação)')}\n",
           f"**{v['decision']}** — {v['note']}\n" +
           ("\n".join(f"- {_t(en, 'Blocker', 'Bloqueio')}: {b}" for b in v["blockers"]) + "\n" if v["blockers"] else ""),
           f"## {_t(en, 'Ranked hypotheses (production only, explainable score)', 'Hipóteses ranqueadas (só produção, score explicável)')}\n"]
    _limit = (inv.stats.get("hunt_constraints") or {}).get("max_hypotheses") or 3
    _strong = top_hypotheses(inv, _limit)
    freeze_displayed(inv, _strong)  # 2.2: H1/H2/H3 do relatório são referência estável
    if _strong:
        for i, x in enumerate(_strong, 1):
            out.append(
                f"{i}. **{x.title}** — `{x.ref()}` ({x.cwe}) · {x.state} · score {x.score}/100\n"
                f"   - {_t(en, 'Why', 'Motivos')}: {'; '.join(x.score_reasons) or na}\n"
                f"   - {_t(en, 'Next step', 'Próximo passo')}: {(x.next_steps or [na])[0]}\n"
                f"   - {_t(en, 'Missing evidence', 'Evidência faltante')}: "
                f"{'; '.join((x.investigation_plan or {}).get('missing_evidence', [])) or na}\n")
    else:
        out.append(_t(en, "No strong hypothesis in production code. Truth includes finding none; "
                          "this does not prove the code is secure.\n",
                      "Nenhuma hipótese forte em código de produção. A verdade inclui não achar; "
                      "isso não prova que o código seja seguro.\n"))
        for h in (inv.stats.get("hot_area_review") or [])[:10]:
            out.append(f"- {_t(en, 'hot area', 'área quente')} {h['area']}: {h['verdict']}"
                       + (f" — {h['discard_reason']}" if h.get("discard_reason") else "") + "\n")
    _repro = inv.stats.get("reproduction_results") or {}
    if _repro:
        out.append(f"## {_t(en, 'Executed hypothesis reproduction (2.3)', 'Reprodução executada de hipóteses (2.3)')}\n")
        for _r in _repro.values():
            _ex = _r.get("execution") or {}
            out.append(f"- **{_r.get('label')}** `{_r.get('ref')}` — **{_r.get('verdict')}**: {_r.get('reason')}")
            out.append(f"  - {_t(en, 'control', 'controle')}: {(_r.get('control') or {}).get('control')}; "
                       f"execução: {_ex.get('status')} exit={_ex.get('exit_code')} "
                       f"cmd=`{_ex.get('cmd_str', '')}` cwd=`{_ex.get('cwd', '')}` "
                       f"log_sha256={_ex.get('log_sha256', '')}")
            if _ex.get("stdout"):
                out.append(f"  - stdout real: ```{str(_ex['stdout'])[-1500:]}```")
        out.append("")
    _deep = inv.stats.get("deep_analysis") or {}
    if _deep:
        out.append(f"## {_t(en, 'Deep AI analysis', 'Análise profunda IA')}\n\n"
                   f"{_deep.get('status')}: {_deep.get('note')}\n"
                   + ("\n".join(f"- {_t(en,'rejected citation','citação rejeitada')}: "
                                  f"{r.get('title')} — {r.get('reason')}"
                                  for r in _deep.get("rejected_citations", [])[:10]) + "\n"
                      if _deep.get("rejected_citations") else ""))
    _noise = noise_findings(inv)
    if _noise:
        out.append(f"## {_t(en, 'Noise/discarded outside production or by-design', 'Ruído/descartados fora de produção ou por design')}\n")
        out += [f"- `{x.ref()}` {x.title} — score {x.score}/100 — {x.discard_reason}" for x in _noise[:40]]
        out.append("")
    if inv.discarded:
        out.append(f"## {_t(en, 'Discarded with reason (file:line)', 'Descartados com motivo (arquivo:linha)')}\n")
        out += [f"- `{d['file']}:{d['line']}` {d['title']} — {d['reason']}" for d in inv.discarded[:40]]
        out.append("")
    issue_first = inv.stats.get("issue_first") or {}
    if issue_first:
        out.append(f"## Issue-first (offline)\n\n- {_t(en, 'Source', 'Fonte')}: {issue_first.get('source')}\n" +
                   "\n".join(f"- #{i.get('id')} {i.get('title')} — {i.get('action')}"
                             for i in issue_first.get("issues", [])[:20]) + "\n")
    out.append(f"## {_t(en, 'Training memory applied', 'Memória de treino aplicada')}\n\n```\n{training_prompt()}\n```\n")
    for i, (k_en, k_pt) in enumerate(SECTIONS, 1):
        out.append(f"## {i}. {k_en if en else k_pt}\n\n{S.get(k_en, na)}\n")
    others = [x for x in ranked if x not in _strong][:40]
    if others:
        out.append(f"## {_t(en, 'Appendix — remaining production items', 'Apêndice — demais itens de produção')}\n")
        out += [f"- `{x.ref()}` {x.title} ({x.cwe}) — {x.state}/{x.confidence}" for x in others]
        out.append("")
    out.append(f"**{_t(en, 'Researcher', 'Pesquisadora')}:** {RESEARCHER}\n\n"
               f"**{_t(en, 'Organization', 'Organização')}:** {ORGANIZATION}\n")
    return redact("\n".join(out))


def write_all(inv, db) -> Path:
    d = report_dir(inv)
    d.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    def w(name: str, content: str):
        atomic_write(d / name, content)
        written.append(name)

    w("SECURITY_REPORT_EN.txt", build_report(inv, "en"))
    w("SECURITY_REPORT_PT_BR.txt", build_report(inv, "pt"))
    w("SECURITY_REPORT_EN.md", build_report(inv, "en"))
    w("SECURITY_REPORT_PT_BR.md", build_report(inv, "pt"))
    ranked = apply_ranking(inv)
    v = send_verdict(inv)
    w("RANKED_HYPOTHESES.txt", f"# Hipóteses ranqueadas — OSPH 2.3\n\nVeredito: {v['decision']}\n" +
      ("\n".join(f"- Bloqueio: {b}" for b in v["blockers"]) + "\n\n" if v["blockers"] else "\n") +
      "\n".join(f"{i}. [{x.score}/100] {x.title} — {x.ref()} ({x.cwe}) {x.state}\n"
                f"   motivos: {'; '.join(x.score_reasons)}\n   próximo: {(x.next_steps or ['-'])[0]}"
                for i, x in enumerate(ranked, 1)) + "\n")
    if inv.poc_runs:
        w("POC_LOG.txt", "# PoC local — logs reais (rede desligada no sandbox)\n\n" +
          "\n\n".join(f"[{r.get('phase')}] {r.get('status')} exit={r.get('exit_code')}\n"
                      f"cmd: {r.get('cmd_str')}\ncwd: {r.get('cwd')}\ncommit: {r.get('commit_sha')}\n"
                      f"started: {r.get('started_at')} finished: {r.get('finished_at')}\n"
                      f"log_sha256: {r.get('log_sha256')}\nstdout:\n{r.get('stdout') or ''}\n"
                      f"stderr:\n{r.get('stderr') or ''}" for r in inv.poc_runs) + "\n")
        w("POC_LOG.json", dumps(inv.poc_runs))
    _repro = inv.stats.get("reproduction_results") or {}
    if _repro:
        from ..reproduce import format_results
        _results = list(_repro.values())
        for _r in _results:  # format_results espera context.function_text
            _r.setdefault("context", {})["function_text"] = _r.get("function_text", "")
        w("REPRODUCTION.txt", "# Reprodução executada de hipóteses — OSPH 2.3\n\n"
          + format_results(inv, _results) + "\n")
        w("REPRODUCTION.json", dumps(_repro))
    _noise = noise_findings(inv)
    if inv.discarded or _noise:
        w("DISCARDED.txt", "# Descartados/ruído com motivo (arquivo:linha)\n\n" +
          "\n".join([f"- {d['file']}:{d['line']} {d['title']} — {d['reason']}" for d in inv.discarded]
                    + [f"- {x.ref()} {x.title} — score {x.score}/100 — {x.discard_reason}"
                       for x in _noise]) + "\n")
    _t2 = top_hypotheses(inv, 1)
    f = _t2[0] if _t2 else None
    steps = set(inv.steps_done)
    if "rootcause" in steps and f:
        rc = inv.review.get("root_cause", {})
        w("ROOT_CAUSE.txt", f"# Root Cause / Causa Raiz\n\n{f.title} — `{f.ref()}` ({f.cwe}) — {f.state}\n\n"
                            + (rc.get("text") or "\n".join(f"- [{s.get('role')}] {s.get('file', f.file)}:{s.get('line')} "
                                                           f"`{s.get('code')}`" for s in f.flow) or INSUFFICIENT) + "\n")
    if "severity" in steps and f:
        w("SECURITY_IMPACT.txt", "# Security Impact / Impacto\n\n" + dumps(f.severity) + "\n")
    patch = inv.patch
    for name in ("REGRESSION_POC.txt", "SECURITY_FIX.patch", "TEST_BEFORE.txt", "TEST_AFTER.txt"):
        if (d / name).exists():
            written.append(name)
    if patch.get("before") not in (None, "NOT RUN") or patch.get("after") not in (None, "NOT RUN"):
        w("TEST_RESULTS.json", dumps({"before": patch.get("before"), "after": patch.get("after"),
                                      "suite": patch.get("suite"), "verdict": patch.get("verdict"),
                                      "suite_raw": patch.get("suite_raw"), "finding": patch.get("finding")}))
    w("EVIDENCE.json", dumps({"investigation": inv.id, "project": inv.project, "findings": [asdict(x) for x in inv.findings],
                              "evidence": [asdict(e) for e in inv.evidence], "logs": inv.logs}))
    w("EVIDENCE_REDACTED.txt", redact("\n".join(f"{x.id} {x.state} {x.ref()} {x.title} :: {x.snippet}" for x in inv.findings)
                                      or "Sem itens."))
    if inv.duplicates:
        w("DUPLICATE_CHECK.txt", "# Duplicate Check\n\n" + inv.duplicates.get("verdict", "") + "\n\n" + dumps(inv.duplicates))
    w("SCOPE_VALIDATION.json", dumps(inv.scope))
    if inv.program.get("research"):
        from ..research.researcher import render
        w("PATCH_REWARDS_REVIEW.txt", "# Patch Rewards / Program Review\n\n" + render(inv.program["research"]) +
          "\n\nEligibility is NOT assumed. Nothing is submitted automatically.\n")
    if patch.get("patch_file") and f:
        from ..patches.engine import commit_message, pr_description
        w("PR_DESCRIPTION.txt", pr_description(inv, f, patch))
        w("COMMIT_MESSAGE.txt", commit_message(inv, f, patch))
    w("AUDIT_TRAIL.json", dumps(db.audit_for(inv.id)))
    sums = [f"{sha256_file(d / n)}  {n}" for n in sorted(set(written)) if (d / n).is_file()]
    atomic_write(d / "SHA256SUMS.txt", "\n".join(sums) + "\n")
    inv.mark_step("report")
    return d

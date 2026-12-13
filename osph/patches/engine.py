"""Patch engine: regression test → BEFORE → minimal fix → diff → AFTER → suite.
Methodology (Kubernetes-style): BEFORE PATCH: FAIL · AFTER PATCH: PASS ·
REGRESSION SUITE: what was actually observed. Nothing is published."""
from __future__ import annotations

import re
from pathlib import Path

from ..core.util import now_iso, sha256_bytes
from ..evidence.model import EvidenceError, EvidenceRecord
from ..regression import generator, runner
from . import autofix, workspace


def _security_outcome(run: dict, security_prefix: tuple = ("test_traversal", "test_input_cannot",
                                                           "TestOSPHTraversal")) -> dict:
    tests = run.get("tests") or {}
    sec = {k: v for k, v in tests.items() if k.startswith(security_prefix)}
    sanity = {k: v for k, v in tests.items() if k not in sec}
    return {"security": sec, "sanity": sanity,
            "security_failed": any(v == "fail" for v in sec.values()),
            "security_passed": bool(sec) and all(v == "pass" for v in sec.values()),
            "sanity_ok": all(v == "pass" for v in sanity.values())}


def compat_analysis(diff: str) -> dict:
    removed_sigs = [l[1:].strip() for l in diff.splitlines()
                    if re.match(r"^-\s*(def |func |fn |public |pub fn )", l)]
    added_raises = [l[1:].strip() for l in diff.splitlines() if re.match(r"^\+.*\b(raise|return .*err|panic\()", l)]
    files = workspace.changed_files_from_patch(diff)
    notes = []
    if removed_sigs:
        notes.append("Assinaturas alteradas/removidas — verificar chamadores: " + "; ".join(removed_sigs[:5]))
    else:
        notes.append("Nenhuma assinatura pública alterada pelo diff.")
    if added_raises:
        notes.append("Novo caminho de erro introduzido (entradas antes aceitas agora são rejeitadas): "
                     + "; ".join(added_raises[:3]))
    return {"files_changed": files, "signature_changes": removed_sigs, "new_error_paths": added_raises,
            "notes": notes}


def llm_patch(finding, ws: Path, llm) -> dict | None:
    """Ask the configured model for a unified diff. The diff is untrusted until tests pass."""
    if llm is None:
        return None
    from ..security.guards import wrap_untrusted
    p = ws / finding.file
    lines = p.read_text(errors="ignore").splitlines()
    lo, hi = max(0, finding.line - 60), min(len(lines), finding.line + 60)
    window = "\n".join(f"{i + 1}: {l}" for i, l in enumerate(lines[lo:hi], lo))
    flow = "\n".join(f"  {s.get('role')}: linha {s.get('line')}: {s.get('code')}" for s in finding.flow or [])
    prompt = (f"Gere a CORREÇÃO MÍNIMA para {finding.cwe} ({finding.title}) em {finding.file}:{finding.line}.\n"
              f"Fluxo observado:\n{flow or '(sem fluxo)'}\n\n"
              f"Responda SOMENTE com um diff unificado (git) dentro de ```diff``` com caminhos a/{finding.file} e "
              f"b/{finding.file}. Não altere assinaturas públicas. Não invente funções que não existem.\n\n"
              + wrap_untrusted(finding.file, window))
    res = llm.complete([{"role": "user", "content": prompt}], purpose="patch")
    if not res.get("ok"):
        return {"error": res.get("error")}
    m = re.search(r"```(?:diff|patch)?\n(.*?)```", res["text"], re.S)
    diff = m.group(1) if m else res["text"]
    if "+++ " not in diff:
        return {"error": "o modelo não devolveu um diff utilizável"}
    pf = ws / ".osph-llm.patch"
    pf.write_text(diff if diff.endswith("\n") else diff + "\n")
    ap = workspace.apply_patch(ws, pf)
    pf.unlink(missing_ok=True)
    if not ap["applied"]:
        return {"error": f"diff do modelo não aplica: {ap['stderr'][:300]}"}
    return {"file": finding.file, "rationale": f"Patch sugerido por {res.get('provider')}/{res.get('model')}; "
                                              "validado somente pelos testes abaixo.", "method": "llm",
            "applied_directly": True}


def develop(inv, finding, root: Path, out_dir: Path, cfg=None, task=None, allow_exec: bool = False,
            llm=None, log=lambda *a, **k: None) -> dict:
    root = Path(root).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    result: dict = {"finding": finding.id, "started": now_iso(), "before": "NOT RUN", "after": "NOT RUN",
                    "suite": "NOT RUN", "verdict": "NOT RUN", "limitations": []}
    protect_before = workspace.snapshot(root, [finding.file])
    ws_info = workspace.create(root, inv.project)
    ws = Path(ws_info["path"])
    result["workspace"] = ws_info
    log(f"cópia isolada criada ({ws_info['method']})", tool="workspace.create")
    if task:
        task.update(step="regression", current=finding.file)
        task.control.safe_point()

    # ---------------------------------------------------------------- 1. regression test
    gen = generator.generate(finding, ws, inv.project_info.get("test_frameworks"))
    result["regression"] = {"supported": gen.supported, "framework": gen.framework, "path": gen.path,
                            "command": gen.command, "property": gen.property,
                            "incorrect_behavior": gen.incorrect_behavior, "notes": gen.notes}
    if gen.supported:
        (ws / gen.path).parent.mkdir(parents=True, exist_ok=True)
        (ws / gen.path).write_text(gen.content, encoding="utf-8")
        if gen.command and gen.command[0] == "go" and "-v" not in gen.command:
            gen.command.insert(2, "-v")
        (out_dir / "REGRESSION_POC.txt").write_text(
            f"# Regression test ({gen.framework})\n\nSecurity property: {gen.property}\n"
            f"Incorrect behavior: {gen.incorrect_behavior}\nFile: {gen.path}\nCommand: {' '.join(gen.command)}\n\n"
            f"```\n{gen.content}\n```\n", encoding="utf-8")
        log(f"teste de regressão gerado: {gen.path}", tool="regression.generate")
    else:
        result["limitations"] += gen.notes

    # ---------------------------------------------------------------- 2. BEFORE
    before_ev = None
    if gen.supported and allow_exec:
        log(f"executando BEFORE: {' '.join(gen.command)}", tool="sandbox.run")
        before = runner.run_tests(gen.command, ws, cfg, task.control if task else None)
        result["before_raw"] = before
        oc = _security_outcome(before)
        result["before"] = ("FAIL" if oc["security_failed"] and oc["sanity_ok"] else
                            "PASS" if before["status"] == "PASS" else
                            f"INCONCLUSIVE ({before['status']}; teste de sanidade "
                            f"{'ok' if oc['sanity_ok'] else 'falhou'})")
        before_ev = inv.add_evidence(EvidenceRecord(
            kind="test_run", summary=f"BEFORE {result['before']}", executed=True,
            data={"phase": "before", "exit_code": before["exit_code"] if result["before"] == "FAIL"
                  else (0 if result["before"] == "PASS" else None), "raw_exit_code": before["exit_code"],
                  "tests": before["tests"], "network_isolated": before["network_isolated"],
                  "cmd": gen.command}, sha256=sha256_bytes((before["stdout"] + before["stderr"]).encode())))
        (out_dir / "TEST_BEFORE.txt").write_text(
            f"$ {' '.join(gen.command)}\nexit_code={before['exit_code']} status={before['status']} "
            f"network_isolated={before['network_isolated']} backend={before['sandbox_backend']}\n"
            f"interpretação: {result['before']}\n\n--- stdout ---\n{before['stdout']}\n--- stderr ---\n"
            f"{before['stderr']}\n", encoding="utf-8")
        if result["before"] == "FAIL":
            try:
                finding.transition("REPRODUCED", "Teste de regressão executado falhou antes do patch "
                                   "(propriedade de segurança violada) e o teste de sanidade passou.", [before_ev],
                                   actor="regression")
            except EvidenceError as e:
                result["limitations"].append(str(e))
    elif gen.supported:
        result["limitations"].append("Execução de testes não autorizada nesta sessão: BEFORE/AFTER = NOT RUN.")
    if task:
        task.update(step="patch")
        task.control.safe_point()

    # ---------------------------------------------------------------- 3. fix
    fix = autofix.propose(finding, ws)
    if fix:
        (ws / fix["file"]).write_text(fix["new_source"], encoding="utf-8")
        log(f"correção mínima aplicada na cópia: {fix['file']}", tool="patch.autofix")
    elif llm is not None:
        fix = llm_patch(finding, ws, llm)
        if fix and fix.get("error"):
            result["limitations"].append(f"Patch por IA não utilizável: {fix['error']}")
            fix = None
        elif fix:
            log("patch sugerido por IA aplicado na cópia (não confiável até os testes)", tool="patch.llm")
    if not fix:
        result["limitations"].append("Nenhuma correção determinística para este padrão e nenhum modelo de IA "
                                     "autorizado/disponível: patch não gerado.")
        result["verdict"] = "NO_PATCH"
        _finish(result, root, protect_before, finding)
        return result
    result["fix"] = {k: v for k, v in fix.items() if k != "new_source"}
    diff = workspace.unified_diff(root, ws, [fix["file"]], [gen.path] if gen.supported else [])
    patch_path = out_dir / "SECURITY_FIX.patch"
    patch_path.write_text(diff, encoding="utf-8")
    patch_ev = inv.add_evidence(EvidenceRecord(kind="patch", summary=f"SECURITY_FIX.patch ({len(diff)} bytes)",
                                               executed=True, sha256=sha256_bytes(diff.encode()),
                                               path=str(patch_path), data={"files": [fix["file"]]}))
    finding.transition("PATCH_CREATED", fix["rationale"], [patch_ev], actor="patch")
    result["patch_file"] = str(patch_path)
    result["compatibility"] = compat_analysis(diff)

    # ---------------------------------------------------------------- 4. AFTER + suite
    if gen.supported and allow_exec:
        if task:
            task.update(step="validate")
            task.control.safe_point()
        log(f"executando AFTER: {' '.join(gen.command)}", tool="sandbox.run")
        after = runner.run_tests(gen.command, ws, cfg, task.control if task else None)
        oc = _security_outcome(after)
        result["after"] = "PASS" if after["status"] == "PASS" and oc["sanity_ok"] else f"FAIL ({after['status']})"
        after_ev = inv.add_evidence(EvidenceRecord(
            kind="test_run", summary=f"AFTER {result['after']}", executed=True,
            data={"phase": "after", "exit_code": after["exit_code"], "tests": after["tests"],
                  "network_isolated": after["network_isolated"], "cmd": gen.command},
            sha256=sha256_bytes((after["stdout"] + after["stderr"]).encode())))
        (out_dir / "TEST_AFTER.txt").write_text(
            f"$ {' '.join(gen.command)}\nexit_code={after['exit_code']} status={after['status']} "
            f"network_isolated={after['network_isolated']}\n\n--- stdout ---\n{after['stdout']}\n--- stderr ---\n"
            f"{after['stderr']}\n", encoding="utf-8")
        suite_cmd = runner.suite_command(inv.project_info, finding.file, ws)
        if suite_cmd:
            log(f"executando suíte de regressão: {' '.join(suite_cmd)}", tool="sandbox.run")
            suite = runner.run_tests(suite_cmd, ws, cfg, task.control if task else None)
            result["suite"] = suite["status"]
            result["suite_raw"] = {k: suite[k] for k in ("cmd", "exit_code", "status", "tests", "duration_s",
                                                         "network_isolated")}
            inv.add_evidence(EvidenceRecord(kind="test_run", summary=f"SUITE {suite['status']}", executed=True,
                                            data={"phase": "suite", "exit_code": suite["exit_code"],
                                                  "tests": suite["tests"], "cmd": suite_cmd}))
        else:
            result["limitations"].append("Suíte nativa do projeto não identificada para execução automática.")
        if result["before"] == "FAIL" and result["after"] == "PASS":
            try:
                finding.transition("PATCH_VALIDATED", "BEFORE=FAIL e AFTER=PASS executados no sandbox; "
                                   f"suíte: {result['suite']}.", [before_ev, after_ev], actor="validate")
                result["verdict"] = "BEFORE_FAIL_AFTER_PASS"
            except EvidenceError as e:
                result["limitations"].append(str(e))
                result["verdict"] = "INCONCLUSIVE"
        elif result["before"] == "PASS":
            result["verdict"] = "NOT_REPRODUCED"
            result["limitations"].append("O comportamento incorreto NÃO foi reproduzido (BEFORE passou): "
                                         "o patch é no máximo endurecimento, não correção comprovada.")
        else:
            result["verdict"] = "INCONCLUSIVE"
    else:
        result["verdict"] = "PATCH_CREATED_NOT_VALIDATED"
    _finish(result, root, protect_before, finding)
    return result


def _finish(result: dict, root: Path, protect_before: dict, finding) -> None:
    after = workspace.snapshot(root, list(protect_before))
    result["original_protection"] = {"files": protect_before, "after": after,
                                     "untouched": after == protect_before}
    result["finished"] = now_iso()


def commit_message(inv, finding, result: dict) -> str:
    area = Path(finding.file).parts[0] if Path(finding.file).parts else inv.project
    short = {"path-traversal": "confine user-supplied paths to the base directory",
             "command-injection": "avoid shell interpretation of untrusted input",
             "deserialization": "use safe deserialization for untrusted data",
             "tls": "re-enable TLS certificate verification",
             "permissions": "restrict file permissions"}.get(finding.category, f"fix {finding.cwe}")
    src = next((s for s in finding.flow if s.get("role") == "source"), None)
    sink = finding.flow[-1] if finding.flow else None
    rc = (f"untrusted value from `{src.get('code')}` reaches `{sink.get('code')}` without validation"
          if src and sink else f"{finding.cwe} pattern at {finding.file}:{finding.line}")
    return (f"{area}: {short}\n\n"
            f"{finding.cwe} in {finding.file}:{finding.line} ({finding.function or 'n/a'}).\n\n"
            f"Root cause: {rc}.\n"
            f"Fix: {result.get('fix', {}).get('rationale', '')}\n\n"
            f"Regression test: {result.get('regression', {}).get('path') or 'n/a'}\n"
            f"Before patch: {result.get('before')} | After patch: {result.get('after')} | "
            f"Regression suite: {result.get('suite')}\n")


def pr_description(inv, finding, result: dict) -> str:
    comp = result.get("compatibility", {})
    return f"""## Summary
Fixes {finding.cwe} — {finding.title} in `{finding.file}` (`{finding.function or '?'}`).

## Root cause
{chr(10).join(f"- `{s.get('file', finding.file)}:{s.get('line')}` ({s.get('role')}): `{s.get('code')}`" for s in finding.flow) or finding.potential_impact}

## Fix
{result.get('fix', {}).get('rationale', '')}

## Tests
- New regression test: `{result.get('regression', {}).get('path') or 'n/a'}`
  (security property: {result.get('regression', {}).get('property') or 'n/a'})
- BEFORE PATCH: **{result.get('before')}**
- AFTER PATCH: **{result.get('after')}**
- REGRESSION SUITE: **{result.get('suite')}** (as observed)

## Compatibility
{chr(10).join('- ' + n for n in comp.get('notes', [])) or '- not analysed'}

## Notes
- If this issue has security impact, follow the project's private disclosure process before opening a public PR.
- Generated with OpenSource Patch Hunter; reviewed and submitted by the researcher (nothing was published automatically).
"""

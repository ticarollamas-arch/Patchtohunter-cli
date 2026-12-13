"""Specialised agents coordinated by the main agent (orchestrator).
They share verifiable evidence through the Investigation and write an audit
trail. Agreement between agents never replaces technical proof."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from ..analysis import engine as static_engine
from ..analysis import logs as log_engine
from ..analysis.project import identify
from ..core import paths
from ..core.util import now_iso, sha256_bytes, slug
from ..evidence.model import RANK, EvidenceRecord
from ..multimodal.detect import detect, extract
from ..research import duplicates, researcher
from ..scope import pipeline as scope_pipeline
from ..security.guards import injection_signals, safe_extract_zip, validate_input_path
from ..security.redact import redact
from . import severity


class Agent:
    name = "agent"
    label = "Agente"

    def __init__(self, engine):
        self.e = engine

    def audit(self, inv, action: str, detail: str = "") -> None:
        self.e.db.audit(action, detail, actor=self.name, session_id=self.e.session.id,
                        investigation_id=inv.id if inv else "")


class MultimodalAgent(Agent):
    name, label = "multimodal", "Agente multimodal"

    def intake(self, item: str, task=None) -> dict:
        info = detect(item)
        kind = info["kind"]
        if kind in ("github_repo", "github_file", "github_issue", "github_pr", "github_commit"):
            url = f"https://github.com/{info['org']}/{info['repo']}.git"
            dest = paths.sub("projects") / f"{slug(info['org'])}__{slug(info['repo'])}"
            if (dest / ".git").exists():
                self.e.tool("git.fetch", f"atualizando cópia existente de {info['org']}/{info['repo']}")
                r = self._git(["git", "-C", str(dest), "pull", "--ff-only", "-q"], task)
            else:
                self.e.tool("git.clone", f"git clone --depth 1 {url}")
                r = self._git(["git", "clone", "-q", "--depth", "1", "--filter=blob:limit=2m", url, str(dest)], task)
            if r.returncode != 0 and not (dest / ".git").exists():
                raise RuntimeError(f"Falha ao clonar: {redact(r.stderr[-300:])}")
            info.update(root=str(dest), subpath="")
        elif kind == "zip":
            dest = paths.sub("projects") / f"zip-{slug(Path(info['path']).stem)}-{sha256_bytes(info['path'].encode())[:8]}"
            if not dest.exists():
                self.e.tool("zip.safe_extract", Path(info["path"]).name)
                safe_extract_zip(Path(info["path"]), dest)
            entries = [p for p in dest.iterdir() if not p.name.startswith(".")]
            info.update(root=str(entries[0] if len(entries) == 1 and entries[0].is_dir() else dest), subpath="")
        elif kind == "directory":
            info.update(root=str(validate_input_path(info["path"])), subpath="")
        elif kind == "source_code":
            p = validate_input_path(info["path"])
            info.update(root=str(p.parent), subpath=p.name)
        else:
            info["root"] = ""
        return info

    def _git(self, cmd, task):
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        if task:
            task.control.register_proc(proc)
        try:
            out, err = proc.communicate(timeout=1800)
        finally:
            if task:
                task.control.unregister_proc(proc)

        class R:  # small result shim
            pass
        r = R()
        r.returncode, r.stdout, r.stderr = proc.returncode, out, err
        return r

    def read(self, item: str) -> dict:
        info = detect(item)
        res = extract(info)
        res["kind"] = info["kind"]
        res["injection_signals"] = injection_signals(res.get("text", ""))
        return res


class ArchitectureAgent(Agent):
    name, label = "architecture", "Agente de arquitetura"

    def run(self, inv, root: Path) -> dict:
        info = identify(root)
        inv.project_info = info
        if info.get("huge_project"):
            inv.limitations.append(
                f"Projeto grande ({', '.join(info['huge_project'])}): análise feita arquivo a arquivo, sem carregar "
                "tudo na memória; compilação completa NÃO foi tentada nesta máquina. Para testes de build, use um "
                "ambiente com mais recursos ou foque em um componente (ex.: 'analisa pkg/kubelet').")
        self.audit(inv, "identify", f"{info.get('name')} sha={info.get('commit_sha')}")
        return info


class ResearchAgent(Agent):
    name, label = "research", "Agente pesquisador"

    def run(self, query: str, project: dict | None, allow_network: bool) -> dict:
        res = researcher.research(query, project, self.e.db, allow_network)
        return res


class ScopeAgent(Agent):
    name, label = "scope", "Agente de escopo"

    def run(self, inv) -> dict:
        sc = scope_pipeline.validate(inv.project_info, self.e.session.context.get("project_hint", ""),
                                     self.e.session.grants)
        inv.scope = sc
        self.audit(inv, "scope_validated", sc["program"]["name"])
        return sc


class StaticAgent(Agent):
    name, label = "static", "Agente de análise estática"

    def run(self, inv, root: Path, task=None, subpath: str = "") -> dict:
        stats = static_engine.scan(root, inv, self.e.db, task, self.e.cfg.get("limits", {}), subpath=subpath,
                                   project_key=f"{inv.project}@{inv.project_info.get('commit_sha', '')[:12]}")
        inv.stats["scan"] = stats
        try:
            from ..method import apply_ranking, enrich_context, scan_hot_areas
            if Path(root).is_dir():
                enrich_context(Path(root), inv)
                constraints = inv.stats.get("hunt_constraints") or {}
                scan_hot_areas(Path(root), inv, constraints.get("hot_areas") or None)
            apply_ranking(inv)
        except Exception as e:  # contexto/ranking nunca derruba a análise
            inv.limitations.append(f"Enriquecimento de contexto/ranking falhou: {e}")
        self.audit(inv, "static_scan", str(stats))
        return stats


class RootCauseAgent(Agent):
    name, label = "rootcause", "Agente de causa raiz"

    def run(self, inv) -> dict:
        from ..method import apply_ranking
        ranked = apply_ranking(inv)
        f = inv.finding() if inv.focus else (ranked[0] if ranked else None)
        if not f:
            inv.review["root_cause"] = {"status": "INSUFFICIENT_EVIDENCE", "text": ""}
            return inv.review["root_cause"]
        inv.focus = f.id
        if f.flow:
            steps = "\n".join(f"  {i + 1}. [{s.get('role')}] {s.get('file', f.file)}:{s.get('line')} — `{s.get('code')}`"
                              for i, s in enumerate(f.flow))
            text = (f"{f.title} em `{f.ref()}` (função `{f.function or '?'}`).\n"
                    f"Fluxo de dados observado no código:\n{steps}\n"
                    f"A causa raiz é o valor chegar ao ponto final sem validação/confinamento no caminho mostrado. "
                    f"Estado: {f.state} — " + ("fonte externa forte (requisição/entrada/argv)." if f.confidence == "high"
                                                else "a fonte é um parâmetro; é preciso provar quem controla esse valor."))
        else:
            text = (f"{f.title} em `{f.ref()}`: apenas correspondência de padrão (sem fluxo rastreado). "
                    "EVIDÊNCIA INSUFICIENTE para afirmar a causa raiz; é necessário rastrear de onde vem o dado.")
        inv.review["root_cause"] = {"status": f.state, "finding": f.id, "text": text, "ts": now_iso()}
        inv.mark_step("rootcause")
        return inv.review["root_cause"]


class SeverityAgent(Agent):
    name, label = "severity", "Agente de severidade"

    def run(self, inv) -> None:
        key = (inv.scope.get("program") or {}).get("key", "")
        for f in sorted(inv.findings, key=lambda x: -RANK.get(x.state, 0))[:200]:
            f.severity = severity.assess(f, key)
        inv.mark_step("severity")


class EvidenceAgent(Agent):
    name, label = "evidence", "Agente de evidências"

    def summary(self, inv, f) -> list[str]:
        return [f"{e.id} [{e.kind}] {'executado' if e.executed else 'registrado'}: {e.summary}"
                for e in inv.evidence_by_ids(f.evidence_ids)]


class ReviewerAgent(Agent):
    """Independent reviewer: re-reads the code, re-checks state requirements,
    downgrades anything unsupported. Agreement is not proof."""
    name, label = "reviewer", "Agente revisor independente"

    def run(self, inv, root: Path) -> dict:
        changes = []
        root = Path(root)
        for f in inv.findings:
            p = root / f.file if root.is_dir() else root
            notes = []
            try:
                lines = p.read_text(errors="ignore").splitlines()
                current = redact(lines[f.line - 1].strip()[:240]) if 0 < f.line <= len(lines) else None
            except OSError:
                current = None
            if current is None:
                f.downgrade("INSUFFICIENT_EVIDENCE", "Revisor: arquivo/linha não existe mais no código disponível.")
                changes.append((f.id, "INSUFFICIENT_EVIDENCE"))
                continue
            if sha256_bytes(current.encode()) != f.snippet_sha256:
                f.downgrade("INSUFFICIENT_EVIDENCE", "Revisor: o trecho citado não corresponde mais ao código (mudou).")
                changes.append((f.id, "INSUFFICIENT_EVIDENCE"))
                continue
            if current.lstrip().startswith(("#", "//", "/*", "*", "--")) and f.state in ("HYPOTHESIS", "UNVERIFIED"):
                f.downgrade("FALSE_POSITIVE", "Revisor: a linha é comentário, não código executável.")
                changes.append((f.id, "FALSE_POSITIVE"))
                continue
            executed = [e for e in inv.evidence_by_ids(f.evidence_ids) if e.executed and e.kind == "test_run"]
            if f.reached("REPRODUCED") and not executed:
                f.downgrade("HYPOTHESIS", "Revisor: estado reproduzido sem execução registrada.")
                changes.append((f.id, "HYPOTHESIS"))
                continue
            for st in f.flow:
                ln = st.get("line", 0)
                if not (0 < ln <= len(lines)):
                    notes.append(f"linha {ln} do fluxo inexistente")
            from ..method import investigation_plan, score_finding
            prev = dict(f.reviewer or {})
            f.reviewer = {**prev, "checked": now_iso(), "snippet_matches": True, "notes": notes,
                          "statement": "Verificado contra o código atual; isso não confirma impacto. "
                                       "Revisor investiga: plano abaixo confirma ou derruba, não só rebaixa.",
                          "investigation_plan": investigation_plan(f)}
            f.investigation_plan = f.reviewer["investigation_plan"]
            score_finding(f, inv.duplicates or None)
        from ..method import apply_ranking
        apply_ranking(inv)
        inv.review["independent"] = {"ts": now_iso(), "changes": changes, "checked": len(inv.findings),
                                     "principle": "Concordância entre agentes ou modelos não substitui comprovação. "
                                                  "Rebaixamento só com motivo; hipótese forte ganha plano de "
                                                  "confirmação/derrubada e próximo passo."}
        inv.mark_step("review")
        self.audit(inv, "independent_review", f"{len(changes)} alterações")
        return inv.review["independent"]


class DuplicateAgent(Agent):
    name, label = "duplicate", "Agente de duplicatas"

    def run(self, inv, root: Path, allow_network: bool) -> dict:
        f = inv.finding()
        if not f:
            return {"verdict": "Sem item para comparar."}
        fd = {"id": f.id, "title": f.title, "file": f.file, "line": f.line, "function": f.function, "cwe": f.cwe,
              "category": f.category, "language": f.language}
        res = duplicates.search(fd, inv.project_info, root, allow_network, self.e.cfg.secret("github"))
        inv.duplicates = res
        inv.add_evidence(EvidenceRecord(kind="duplicate_search", summary=res["verdict"][:120], executed=True,
                                        data={"sources_ran": res["sources_ran"]}))
        inv.mark_step("duplicates")
        self.audit(inv, "duplicate_search", res["verdict"][:200])
        return res


class LogAgent(Agent):
    name, label = "log", "Agente de logs"

    def run(self, inv, text: str, root: Path | None) -> dict:
        res = log_engine.interpret(text, root)
        sig = injection_signals(text)
        if sig:
            res["injection_signals"] = sig
        if inv is not None:
            inv.logs.append({"ts": now_iso(), "lines": res["lines"], "frames": len(res["frames"]),
                             "root_cause": res["root_cause"], "hints": res["security_hints"]})
            inv.add_evidence(EvidenceRecord(kind="log", summary=f"log com {res['lines']} linhas, "
                                                                  f"{len(res['frames'])} frames", executed=False,
                                            sha256=sha256_bytes(text.encode()),
                                            data={"root_cause": res["root_cause"]}))
        return res


class AITriageAgent(Agent):
    """Asks the configured model for a second opinion on each hypothesis.
    The opinion re-orders the list and is shown to the researcher; it NEVER promotes a state
    (agreement with a model is not evidence)."""
    name, label = "ai_triage", "Agente de triagem por IA"
    VERDICTS = ("promissor", "investigar", "provavel_falso_positivo", "por_design")

    def run(self, inv, root: Path, task=None, limit: int = 15) -> dict:
        import json as _json
        import re as _re
        from ..evidence.model import priority
        from ..security.guards import wrap_untrusted
        root = Path(root)
        done, errors = 0, []
        from ..method import apply_ranking
        for f in apply_ranking(inv)[:limit]:  # só produção, sem ruído de CI/teste
            if task:
                task.update(step="triage", current=f.ref())
                task.control.safe_point()
            p = root / f.file if root.is_dir() else root
            try:
                lines = p.read_text(errors="ignore").splitlines()
            except OSError:
                continue
            lo, hi = max(0, f.line - 30), min(len(lines), f.line + 25)
            window = "\n".join(f"{i + 1}: {l}" for i, l in enumerate(lines[lo:hi], lo))
            from ..method import LUNA_METHOD, training_prompt
            prompt = (
                LUNA_METHOD + "\n" + training_prompt() + "\n"
                f"Projeto: {inv.project}. Hipótese do analisador estático: {f.title} ({f.cwe}) em {f.ref()}, "
                f"score {getattr(f, 'score', 0)} motivos {getattr(f, 'score_reasons', [])}, "
                f"contexto promessas={(f.context or {}).get('promises')} guards={(f.context or {}).get('guards')}. "
                f"função {f.function or '?'}. Fluxo: {[s.get('code') for s in f.flow] or 'nenhum'}.\n"
                "Avalie SOMENTE com base no código mostrado. Responda APENAS um JSON com as chaves: "
                '"verdict" (um de: promissor, investigar, provavel_falso_positivo, por_design), '
                '"motivo" (1-2 frases em português), "como_verificar" (1 frase: o teste/leitura que confirmaria). '
                "Não invente arquivos, funções ou CVEs. Se não der para saber, use investigar.\n\n"
                + wrap_untrusted(f.file, redact(window)))
            res = self.e.ai.complete([{"role": "system", "content": "Você é um revisor de segurança cético. "
                                       "Comportamento intencional da biblioteca é por_design."},
                                      {"role": "user", "content": prompt}], max_tokens=400, purpose="triage")
            if not res.get("ok"):
                detail = res.get("errors") or [res.get("error", "erro")]
                errors.extend(redact(str(e))[:300] for e in detail)
                if len(errors) >= 2:
                    break
                continue
            m = _re.search(r"\{.*\}", res["text"], _re.S)
            try:
                data = _json.loads(m.group(0)) if m else {}
            except ValueError:
                data = {}
            verdict = str(data.get("verdict", "")).strip().lower().replace(" ", "_")
            if verdict not in self.VERDICTS:
                continue
            f.reviewer = dict(f.reviewer or {})
            f.reviewer["ai_triage"] = {"verdict": verdict, "motivo": str(data.get("motivo", ""))[:400],
                                       "como_verificar": str(data.get("como_verificar", ""))[:300],
                                       "provider": res.get("provider"), "model": res.get("model"), "ts": now_iso(),
                                       "note": "opinião de IA — orienta a prioridade, não é evidência"}
            done += 1
        from ..method import apply_ranking as _rank
        _rank(inv)  # por_design/documentado rebaixa do topo de verdade
        inv.review["ai_triage"] = {"ts": now_iso(), "triaged": done, "errors": errors[:5],
                                   "note": ("triagem IA não avaliou nada; seguindo offline sem fingir"
                                            if done == 0 and errors else "")}
        inv.mark_step("triage")
        self.audit(inv, "ai_triage", f"{done} itens triados; erros: {errors[:2]}")
        return inv.review["ai_triage"]


class OpsecAgent(Agent):
    name, label = "opsec", "Agente de segurança operacional"

    def check_tools(self) -> dict:
        from ..security.sandbox import detect_backend
        return {"sandbox_backend": detect_backend(), "git": bool(shutil.which("git")),
                "pdftotext": bool(shutil.which("pdftotext")), "tesseract": bool(shutil.which("tesseract"))}

"""OSPH 2.0 — método Luna: hotspots, contexto, fluxo multi-linguagem, ranking,
revisor investigativo, PoC local reproduzível, veredito NÃO ENVIAR, treino."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from helpers import EXAMPLE, fresh_home


class TMethod(unittest.TestCase):
    def setUp(self):
        fresh_home()

    def test_hotspot_and_promise_vs_code(self):
        from osph.analysis.engine import analyze_file, iter_files
        src = ("package kms\n"
               "// DEK must expire up to 3 minutes; writes only up to expiration, never after revoke\n"
               "func Check() error {\n"
               "\tif !healthy { rotateDEKOnKeyIDChange(); extendExpiration() }\n"
               "\treturn nil\n}\n")
        found, _ = analyze_file(Path("config.go"), "pkg/apiserver/encryption/kms/config.go", src, "Go")
        promise = [f for f in found if f["rule_id"] == "method.promise_vs_code"]
        self.assertTrue(promise, found)
        self.assertEqual(promise[0]["state"], "HYPOTHESIS")  # nunca confirmado por padrão
        self.assertTrue(promise[0]["context"]["promises"])
        d = Path(tempfile.mkdtemp())
        (d / "zzz_generic.py").write_text("x = 1\n")
        (d / "pkg").mkdir(); (d / "pkg" / "auth_token.py").write_text("y = 2\n")
        order = [str(p.relative_to(d)) for p in iter_files(d)]
        self.assertLess(order.index("pkg/auth_token.py"), order.index("zzz_generic.py"))

    def test_flow_beyond_python(self):
        from osph.analysis.engine import analyze_file
        cases = {
            "Go": ("pkg/auth/x.go", "package x\nfunc C(req string){ n := req; exec.Command(\"sh\",\"-c\",n) }\n"),
            "JavaScript": ("src/auth.js", "function h(req){ const q = req.query.q; eval(q); }\n"),
            "TypeScript": ("src/auth.ts", "function h(req:any){ const q = req.query.q; eval(q); }\n"),
            "Rust": ("src/main.rs", "fn h(input: String){ let c = input; Command::new(\"sh\").arg(c); }\n"),
            "Java": ("Auth.java", "class A{ void h(String input){ String q = input; new ProcessBuilder(q); } }\n"),
            "C": ("a.c", "void h(char *input){ char *c = input; system(c); }\n"),
            "C++": ("a.cpp", "void h(std::string input){ auto c = input; system(c.c_str()); }\n"),
        }
        for lang, (name, src) in cases.items():
            found, _ = analyze_file(Path(name), name, src, lang)
            flows = [f for f in found if f["rule_id"].endswith(".flow")]
            self.assertTrue(flows, (lang, found))
            self.assertEqual(flows[0]["state"], "STATIC_SUPPORTED")
            self.assertIn("heurística", flows[0]["potential_impact"])

    def test_ranking_reviewer_plan_and_verdict_block(self):
        from osph.evidence.model import Finding, Investigation
        from osph.method import apply_ranking, investigation_plan, verdict
        inv = Investigation(project="demo", target="/tmp/demo")
        f = Finding(title="t", category="authorization", cwe="CWE-862",
                    file="pkg/auth/kms.go", line=10, snippet="extend()", language="Go",
                    rule_id="method.promise_vs_code", security_area="credentials",
                    function="Check", confidence="medium",
                    flow=[{"file": "pkg/auth/kms.go", "line": 9, "code": "// must expire", "role": "promise"},
                          {"file": "pkg/auth/kms.go", "line": 10, "code": "extend()", "role": "contradiction"}],
                    context={"promise_vs_code": True, "promises": [{"line": 9}], "guards": [],
                             "callers": [{"file": "a.go", "line": 1}], "neighbor_tests": []})
        inv.findings.append(f)
        ranked = apply_ranking(inv)
        self.assertLessEqual(ranked[0].score, 40)  # 2.1: promessa isolada tem teto 40
        self.assertTrue(ranked[0].score_reasons)
        self.assertTrue(ranked[0].next_steps)
        plan = investigation_plan(f)
        self.assertTrue(plan["confirm"] and plan["refute"] and plan["questions"])
        v = verdict(inv, f)
        self.assertEqual(v["decision"], "NÃO ENVIAR")
        self.assertTrue(any("PoC" in b for b in v["blockers"]))
        self.assertTrue(any("duplicata" in b for b in v["blockers"]))

    def test_poc_reproduced_only_with_real_log_and_blocked_network(self):
        from osph.evidence.model import Finding, Investigation
        from osph.method import run_poc
        inv = Investigation(project="synthetic_vuln", target=str(EXAMPLE))
        f = Finding(title="path traversal sintético", category="path-traversal", cwe="CWE-22",
                    file="app.py", line=9, snippet="", language="Python")
        inv.findings.append(f); inv.focus = f.id
        rec = run_poc(inv, f, ["python3", "-m", "unittest", "discover", "-v"], EXAMPLE,
                      phase="before", expected_marker="FAIL")
        self.assertEqual(rec["status"], "REPRODUCED")
        self.assertEqual(f.state, "REPRODUCED")
        self.assertTrue(rec["log_sha256"] and rec["started_at"] and rec["finished_at"])
        self.assertIn("FAIL", rec["stderr"] + rec["stdout"])
        self.assertFalse((EXAMPLE / ".osph-home").exists())  # original intocado (cópia isolada)
        inv2 = Investigation(project="x", target="/tmp")
        f2 = Finding(title="t", category="ssrf", cwe="CWE-918", file="a.py", line=1, snippet="")
        inv2.findings.append(f2)
        rec2 = run_poc(inv2, f2, ["curl", "https://example.com"], EXAMPLE, phase="before")
        self.assertEqual(rec2["status"], "NOT RUN")
        self.assertEqual(f2.state, "HYPOTHESIS")  # texto/bloqueio nunca confirma

    def test_training_feedback_changes_ranking(self):
        from osph.evidence.model import Finding, Investigation
        from osph.method import apply_ranking, load_feedback, record_feedback
        record_feedback("duplicado", category="xss", note="já tinha PR público")
        self.assertEqual(len(load_feedback()), 1)
        inv = Investigation(project="demo", target="/tmp")
        f = Finding(title="x", category="xss", cwe="CWE-79", file="src/web.js", line=1,
                    snippet="el.innerHTML=q", confidence="medium")
        inv.findings.append(f)
        apply_ranking(inv)
        self.assertTrue(any("treino" in r for r in f.score_reasons), f.score_reasons)

    def test_issue_first_offline_and_discarded_with_reason(self):
        from osph.analysis.engine import scan
        from osph.core.db import DB
        from osph.evidence.model import Investigation
        d = Path(tempfile.mkdtemp())
        (d / "issues.json").write_text(json.dumps([
            {"id": 1, "title": "auth token credential leak", "labels": ["security"]},
            {"id": 2, "title": "auth bypass", "labels": ["security"], "pr": 99}]))
        (d / "handler.py").write_text(
            "import os\ndef h(name):\n    if validate_path(name):\n        pass\n"
            "    return open(name).read()\n")
        inv = Investigation(project="demo", target=str(d))
        scan(d, inv, DB())
        issues = inv.stats["issue_first"]["issues"]
        self.assertEqual(issues[0]["id"], 1)
        self.assertEqual(issues[1]["action"], "descartar: já tem PR")

    def test_report_top_ranked_verdict_and_md(self):
        from osph.core.db import DB
        from osph.evidence.model import Finding, Investigation
        from osph.reports.writer import build_report, write_all
        inv = Investigation(project="demo", target="/tmp/demo")
        inv.project_info = {"commit_sha": "a" * 40, "branch": "main"}
        f = Finding(title="Hipótese forte", category="authorization", cwe="CWE-862",
                    file="pkg/auth/kms.go", line=10, snippet="extend()", confidence="medium",
                    rule_id="method.promise_vs_code", security_area="credentials")
        inv.findings.append(f); inv.focus = f.id
        pt = build_report(inv, "pt")
        self.assertLess(pt.index("Veredito de envio"), pt.index("## 1."))
        self.assertIn("NÃO ENVIAR", pt)
        self.assertIn("Hipóteses ranqueadas", pt)
        self.assertIn("NOT RUN", pt)  # sem PoC, relatório diz que não executou
        d = write_all(inv, DB())
        for name in ("SECURITY_REPORT_PT_BR.txt", "SECURITY_REPORT_PT_BR.md",
                     "SECURITY_REPORT_EN.md", "RANKED_HYPOTHESES.txt"):
            self.assertTrue((d / name).is_file(), name)

    def test_cli_hunt_and_feedback(self):
        from osph.cli.main import main
        self.assertEqual(main(["feedback", "acerto", "--category", "authorization",
                               "--note", "promessa vs código"]), 0)
        self.assertEqual(main(["hunt", str(EXAMPLE)]), 0)
        self.assertEqual(main(["method"]), 0)
        # PoC sem autorização explícita não executa
        self.assertEqual(main(["poc", "--cwd", str(EXAMPLE), "--",
                               "python3", "-m", "unittest"]), 2)


if __name__ == "__main__":
    unittest.main()

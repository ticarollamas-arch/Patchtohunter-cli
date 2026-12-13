"""Regressão 2.1 — falha real werkzeug 2026-12-12 + análise profunda.

Topo era promessa-vs-código CWE-862 score 100 em .github/workflows/lock.yaml,
instrução assertiva virava patch do item antigo, IA dizia por design e o
item continuava no topo com dupla contagem de área sinônima.
"""
import json
import tempfile
import unittest
from pathlib import Path

from helpers import fresh_home

ASSERTIVE = ("Seja assertiva agora. Analisa só código de produção do Werkzeug, ignora "
             ".github, workflow, teste, exemplo e documentação. Procura nas áreas quentes: "
             "safe_join e path traversal, debugger, parser multipart, cookie e sessão, "
             "proxy fix, redirect e header. Para cada hipótese, lê função inteira, chamadores "
             "e teste vizinho, mostra arquivo e linha, promessa contra código, source até sink "
             "e impacto real. Descarta duplicado, documentado e sem impacto, com motivo. "
             "Traz no máximo 3 hipóteses ranqueadas, com evidência faltante e plano de PoC "
             "local reproduzível. Não inventa, não confirma sem log real e mantém NÃO ENVIAR "
             "até provar.")


def werkzeug_fixture(root: Path) -> Path:
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "lock.yaml").write_text(
        "# This workflow must only allow writes up to 60 days; never continue after lock\n"
        "name: lock\non: schedule\njobs:\n  lock:\n    steps:\n"
        "      - run: echo extend continue allow retry\n")
    pkg = root / "src" / "werkzeug"
    (pkg / "sansio").mkdir(parents=True)
    (pkg / "middleware").mkdir()
    (pkg / "utils.py").write_text(
        "import os\n\n"
        "def safe_join(directory, *pathnames):\n"
        "    # only allow paths inside directory, never escape confinement\n"
        "    final = os.path.join(directory, *pathnames)\n"
        "    if not final.startswith(directory):\n"
        "        raise ValueError('escape')\n"
        "    return final\n")
    (pkg / "_reloader.py").write_text(
        "# only reload when files change; continue watching\n"
        "def watch():\n"
        "    while True:\n"
        "        continue\n")
    (pkg / "sansio" / "multipart.py").write_text(
        "# parser must only accept the boundary declared in headers\n"
        "class MultiPartParser:\n"
        "    def parse(self, data):\n"
        "        return data.split(b'--')\n")
    (pkg / "sansio" / "http.py").write_text(
        "# cookies are only parsed, never trusted for authorization\n"
        "def parse_cookie(header):\n"
        "    return dict(p.split('=', 1) for p in header.split(';') if '=' in p)\n"
        "def dump_cookie(key, value):\n"
        "    return f'{key}={value}'\n")
    (pkg / "serving.py").write_text(
        "# server only serves the app; allow threaded requests\n"
        "def run_simple(app):\n"
        "    return app\n")
    (pkg / "debug").mkdir()
    (pkg / "debug" / "__init__.py").write_text(
        "class DebuggedApplication:\n"
        "    def __init__(self, app, evalex=False):\n"
        "        self.app, self.evalex = app, evalex\n")
    (pkg / "middleware" / "proxy_fix.py").write_text(
        "class ProxyFix:\n"
        "    def __init__(self, app, x_for=1):\n"
        "        self.app, self.x_for = app, x_for\n")
    (pkg / "wrappers.py").write_text(
        "def redirect(location):\n"
        "    return {'Location': location, 'status': 302}\n")
    tests = root / "tests"
    tests.mkdir()
    (tests / "test_utils.py").write_text(
        "from werkzeug.utils import safe_join\n"
        "def test_safe_join():\n    assert safe_join('/a', 'b')\n")
    return root


class T21(unittest.TestCase):
    def setUp(self):
        fresh_home()

    def test_lock_yaml_never_top_nor_high_score(self):
        from osph.analysis.engine import analyze_file, scan
        from osph.core.db import DB
        from osph.evidence.model import Finding, Investigation
        from osph.method import apply_ranking, classify_path, noise_findings, top_hypotheses
        self.assertFalse(classify_path(".github/workflows/lock.yaml")[0])
        found, _ = analyze_file(Path("lock.yaml"), ".github/workflows/lock.yaml",
                                "# must only allow writes up to 60 days, never after revoke\n"
                                "run: extendExpiration continue\n", "YAML")
        self.assertFalse([f for f in found if f["rule_id"] == "method.promise_vs_code"], found)
        inv = Investigation(project="werkzeug", target="/tmp/w")
        f = Finding(title="Promessa vs código", category="authorization", cwe="CWE-862",
                    file=".github/workflows/lock.yaml", line=19, snippet="continue",
                    rule_id="method.promise_vs_code", security_area="trust_boundary",
                    confidence="medium",
                    flow=[{"file": ".github/workflows/lock.yaml", "line": 18, "code": "# must", "role": "promise"},
                          {"file": ".github/workflows/lock.yaml", "line": 19, "code": "continue",
                           "role": "contradiction"}],
                    context={"promise_vs_code": True, "promises": [1], "callers": [1],
                             "neighbor_tests": [1], "guards": []})
        inv.findings.append(f)
        self.assertEqual(apply_ranking(inv), [])
        self.assertEqual(top_hypotheses(inv, 3), [])
        self.assertLessEqual(f.score, 15)
        self.assertIn("CI/workflow", f.discard_reason)
        self.assertEqual(noise_findings(inv), [f])
        # scan completo da fixture: lock.yaml só em descartados
        d = werkzeug_fixture(Path(tempfile.mkdtemp()))
        inv2 = Investigation(project="werkzeug", target=str(d))
        scan(d, inv2, DB())
        self.assertFalse([x for x in inv2.findings if ".github" in x.file])
        # sem sinal ou só em descartados — nunca achado/topo
        self.assertTrue(all(".github" not in x.file for x in inv2.findings))

    def test_assertive_instruction_is_new_hunt_not_patch(self):
        from osph.core.intent import detect, parse_hunt_constraints
        it = detect(ASSERTIVE)
        self.assertEqual(it.name, "analyze", it)
        self.assertTrue(it.entities["assertive_hunt"])
        c = it.entities["constraints"]
        self.assertEqual(c["max_hypotheses"], 3)
        self.assertTrue(c["production_only"])
        for area in ("safe_join/path traversal", "debugger", "multipart parser",
                     "cookie/sessão", "proxy fix", "redirect/header"):
            self.assertIn(area, c["hot_areas"])
        self.assertEqual(parse_hunt_constraints("traz no máximo 3 hipóteses")["max_hypotheses"], 3)
        # pedido explícito de patch continua patch
        self.assertEqual(detect("desenvolva a correção desse item").name, "develop_patch")
        self.assertEqual(detect("corrija isso agora").name, "develop_patch")

    def test_no_double_count_and_promise_cap_and_generic_cwe(self):
        from osph.evidence.model import Finding, Investigation
        from osph.method import apply_ranking, hotspot_score
        score, reasons = hotspot_score("src/auth/authorization.py", "authorize",
                                       "authorization", "trust_boundary")
        self.assertLessEqual(score, 25, reasons)
        self.assertFalse(any(r.startswith("+18") and "autorização" in r for r in reasons[1:]), reasons)
        inv = Investigation(project="w", target="/tmp")
        for rel in ("src/werkzeug/_reloader.py", "src/werkzeug/sansio/multipart.py",
                    "src/werkzeug/sansio/http.py", "src/werkzeug/serving.py"):
            f = Finding(title="Promessa vs código", category="authorization", cwe="CWE-862",
                        file=rel, line=21, snippet="continue", rule_id="method.promise_vs_code",
                        security_area="trust_boundary", confidence="medium",
                        flow=[{"file": rel, "line": 20, "code": "# only", "role": "promise"},
                              {"file": rel, "line": 21, "code": "continue", "role": "contradiction"}],
                        context={"promise_vs_code": True, "promises": [1], "callers": [1],
                                 "neighbor_tests": [1], "guards": []},
                        potential_impact="impacto genérico")
            inv.findings.append(f)
        ranked = apply_ranking(inv)
        self.assertTrue(all(f.score <= 40 for f in ranked), [(f.file, f.score, f.score_reasons) for f in ranked])

    def test_promise_detector_requires_security_promise_and_real_divergence(self):
        from osph.analysis.engine import analyze_file
        generic = ("# only reload when files change; continue watching, allow retry\n"
                   "def watch():\n    while True:\n        continue\n")
        found, _ = analyze_file(Path("_reloader.py"), "src/werkzeug/_reloader.py", generic, "Python")
        self.assertFalse([f for f in found if f["rule_id"] == "method.promise_vs_code"], found)
        real = ("package kms\n"
                "// DEK must expire up to 3 minutes; writes only up to expiration, never after revoke\n"
                "func Check() error {\n\tif !healthy { extendExpiration() }\n\treturn nil\n}\n")
        found, _ = analyze_file(Path("config.go"), "pkg/auth/kms/config.go", real, "Go")
        promise = [f for f in found if f["rule_id"] == "method.promise_vs_code"]
        self.assertTrue(promise, found)
        self.assertEqual(promise[0]["category"], "promise-vs-code")  # CWE genérico não infla

    def test_ai_by_design_demoted_out_of_top(self):
        from osph.evidence.model import Finding, Investigation
        from osph.method import apply_ranking, noise_findings, top_hypotheses
        inv = Investigation(project="w", target="/tmp")
        f = Finding(title="Promessa vs código", category="authorization", cwe="CWE-862",
                    file="src/werkzeug/serving.py", line=113, snippet="allow",
                    rule_id="method.promise_vs_code", security_area="trust_boundary",
                    confidence="high",
                    flow=[{"file": "src/werkzeug/serving.py", "line": 1, "code": "x", "role": "source"},
                          {"file": "src/werkzeug/serving.py", "line": 113, "code": "allow", "role": "sink"}],
                    context={"promise_vs_code": True, "callers": [1], "neighbor_tests": [1], "guards": []},
                    potential_impact="impacto alegado")
        f.reviewer = {"ai_triage": {"verdict": "por_design",
                                    "motivo": "comportamento documentado, sem risco"}}
        inv.findings.append(f)
        self.assertEqual(apply_ranking(inv), [])
        self.assertEqual(top_hypotheses(inv, 3), [])
        self.assertLessEqual(f.score, 20)
        self.assertIn("por_design", f.discard_reason)
        self.assertEqual(noise_findings(inv), [f])

    def test_hot_areas_and_limit_three_and_report(self):
        from osph.analysis.engine import scan
        from osph.core.db import DB
        from osph.evidence.model import Investigation
        from osph.method import scan_hot_areas, top_hypotheses
        from osph.reports.writer import build_report
        d = werkzeug_fixture(Path(tempfile.mkdtemp()))
        inv = Investigation(project="werkzeug", target=str(d))
        inv.stats["hunt_constraints"] = {"max_hypotheses": 3, "production_only": True,
                                         "hot_areas": ["safe_join/path traversal", "debugger",
                                                       "multipart parser", "cookie/sessão",
                                                       "proxy fix", "redirect/header"]}
        inv.stats["deep_analysis"] = {"status": "NOT RUN",
                                      "note": "análise profunda IA NÃO EXECUTADA (offline)"}
        scan(d, inv, DB())
        review = scan_hot_areas(d, inv, inv.stats["hunt_constraints"]["hot_areas"])
        self.assertEqual(len(review), 6)
        self.assertTrue(all(r["locations"] for r in review), review)
        self.assertLessEqual(len(top_hypotheses(inv, 3)), 3)
        pt = build_report(inv, "pt")
        self.assertIn("NÃO ENVIAR", pt)
        self.assertNotIn("lock.yaml:19 — hipótese · score 100", pt)
        self.assertIn("Análise profunda IA", pt)
        self.assertIn("NÃO EXECUTADA", pt)

    def test_deep_analysis_mock_validates_citations_and_adversarial(self):
        from osph.evidence.model import Investigation
        from osph.method import run_deep_analysis, top_hypotheses
        d = werkzeug_fixture(Path(tempfile.mkdtemp()))
        inv = Investigation(project="werkzeug", target=str(d))
        calls = []

        def mock(messages):
            calls.append(messages)
            if len(calls) == 1:
                return {"ok": True, "provider": "mock", "model": "mock-1", "text": json.dumps({
                    "hypotheses": [
                        {"title": "safe_join confinamento a provar", "cwe": "CWE-22",
                         "source": {"file": "src/werkzeug/utils.py", "line": 3,
                                    "quote": "def safe_join(directory, *pathnames):"},
                         "sink": {"file": "src/werkzeug/utils.py", "line": 5,
                                  "quote": "final = os.path.join(directory, *pathnames)"},
                         "impact": "escape do diretório base se startswith falhar",
                         "missing_evidence": ["PoC local"], "preconditions": ["pathnames controlável"]},
                        {"title": "alucinação", "cwe": "CWE-862",
                         "source": {"file": "src/werkzeug/nao_existe.py", "line": 999, "quote": "x"},
                         "sink": {"file": "src/werkzeug/utils.py", "line": 5, "quote": "os.path.join"},
                         "impact": "inventado", "missing_evidence": [], "preconditions": []},
                        {"title": "citação falsa de trecho", "cwe": "CWE-22",
                         "source": {"file": "src/werkzeug/utils.py", "line": 3,
                                    "quote": "eval(request.args['cmd'])"},
                         "sink": {"file": "src/werkzeug/utils.py", "line": 5, "quote": "os.path.join"},
                         "impact": "inventado", "missing_evidence": [], "preconditions": []},
                    ]})}
            return {"ok": True, "provider": "mock", "model": "mock-1",
                    "text": json.dumps({"verdict": "investigar",
                                        "motivo": "guard existe; provar bypass com PoC local"})}

        r = run_deep_analysis(inv, d, mock, areas=["safe_join/path traversal"])
        self.assertEqual(r["status"], "EXECUTED")
        self.assertEqual(r["accepted"], 1, r)
        self.assertEqual(len(r["rejected_citations"]), 2, r)
        self.assertEqual(inv.findings[0].state, "HYPOTHESIS")  # IA nunca confirma
        self.assertTrue(calls[0][1]["content"].count("safe_join"))

        # adversarial por_design rebaixa
        inv2 = Investigation(project="werkzeug", target=str(d))
        calls.clear()

        def mock2(messages):
            calls.append(messages)
            if len(calls) == 1:
                return mock(messages) if False else {"ok": True, "provider": "mock", "model": "m",
                    "text": json.dumps({"hypotheses": [{
                        "title": "serving allow", "cwe": "CWE-693",
                        "source": {"file": "src/werkzeug/serving.py", "line": 2, "quote": "def run_simple(app):"},
                        "sink": {"file": "src/werkzeug/serving.py", "line": 3, "quote": "return app"},
                        "impact": "alegado", "missing_evidence": [], "preconditions": []}]})}
            return {"ok": True, "provider": "mock", "model": "m",
                    "text": json.dumps({"verdict": "por_design",
                                        "motivo": "comportamento documentado, sem impacto"})}

        r2 = run_deep_analysis(inv2, d, mock2, areas=["redirect/header"])
        self.assertEqual(r2["accepted"], 1)
        self.assertEqual(top_hypotheses(inv2, 3), [])
        self.assertLessEqual(inv2.findings[0].score, 20)

        # offline declara não executada
        inv3 = Investigation(project="w", target=str(d))
        r3 = run_deep_analysis(inv3, d, None)
        self.assertEqual(r3["status"], "NOT RUN")
        self.assertIn("NÃO EXECUTADA", r3["note"])


if __name__ == "__main__":
    unittest.main()

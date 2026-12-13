"""Regressão 2.2 — falha real werkzeug 2026-12-12 (reprodução virou listagem).

Ana pediu execução com veredito único DESCARTADO/REPRODUCED nas hipóteses
exibidas; a 2.1 só listou hipóteses de novo e trocou a H3
(serving.py:745 unlink -> file_storage.py:185).
"""
import tempfile
import unittest
from pathlib import Path

from helpers import engine, fresh_home

ANA_MSG = ("Não me dá tutorial e não joga o trabalho pra mim. Executa você agora, em "
           "cópia isolada de laboratório. Mostra a função inteira de serving.py:{h1}, quem "
           "chama, qual guard existe e quem controla o caminho. Roda teste local real e "
           "captura comando, log, exit code e resultado. No final dá veredito único: "
           "DESCARTADO com motivo, ou REPRODUCED com log provando leitura fora do "
           "diretório permitido. Sem log real, não confirma. Faz o mesmo julgamento nas "
           "hipóteses 2 e 3 e encerra as três.")


def werkzeug_fixture(root: Path) -> dict:
    """Fixture estilo werkzeug: H1 escape remoto, H2 save(dst) app, H3 unlink interno."""
    pkg = root / "src" / "werkzeug"
    (pkg / "datastructures").mkdir(parents=True)
    serving = (
        "import os\n\n\n"
        "def export_debug(base_path, filename, content):\n"
        "    path = os.path.join(base_path, filename)\n"
        "    with open(path, 'w', encoding='utf-8') as fh:\n"
        "        fh.write(content)\n"
        "    return path\n\n\n"
        "def cleanup_temp(path):\n"
        "    os.unlink(path)\n")
    (pkg / "serving.py").write_text(serving)
    storage = (
        "import os\n\n\n"
        "class FileStorage:\n"
        "    def __init__(self, stream=None, filename=None):\n"
        "        self.stream = stream\n"
        "        self.filename = filename\n\n"
        "    def save(self, dst):\n"
        "        with open(dst, 'wb') as fh:\n"
        "            fh.write(self.stream.read())\n\n"
        "    def close(self):\n"
        "        if self.stream is not None:\n"
        "            self.stream.close()\n")
    (pkg / "datastructures" / "file_storage.py").write_text(storage)
    (pkg / "app.py").write_text(
        "import os, tempfile\n"
        "from flask import request\n"
        "from werkzeug.serving import cleanup_temp, export_debug\n"
        "from werkzeug.utils import secure_filename\n\n"
        "UPLOAD_DIR = '/tmp/uploads'\n\n"
        "def view(storage):\n"
        "    export_debug(UPLOAD_DIR, request.args.get('name'), 'x')\n"
        "    storage.save(os.path.join(UPLOAD_DIR, secure_filename(storage.filename)))\n"
        "    fd, temp_path = tempfile.mkstemp()\n"
        "    cleanup_temp(temp_path)\n")
    (pkg / "utils.py").write_text(
        "import os\n\n"
        "def secure_filename(name):\n"
        "    return os.path.basename(name)\n\n"
        "def safe_join(directory, *pathnames):\n"
        "    final = os.path.join(directory, *pathnames)\n"
        "    if not os.path.abspath(final).startswith(os.path.abspath(directory)):\n"
        "        raise ValueError('escape')\n"
        "    return final\n")
    tests = root / "tests"
    tests.mkdir()
    (tests / "test_serving.py").write_text(
        "from werkzeug.serving import export_debug\n\n"
        "def test_export_debug(tmp_path):\n"
        "    assert export_debug(str(tmp_path), 'a.txt', 'x')\n")
    lines = serving.splitlines()
    h1 = next(i for i, l in enumerate(lines, 1) if "open(path" in l)
    h3 = next(i for i, l in enumerate(lines, 1) if "os.unlink" in l)
    slines = storage.splitlines()
    h2 = next(i for i, l in enumerate(slines, 1) if "open(dst" in l)
    h2b = next(i for i, l in enumerate(slines, 1) if "self.stream.close" in l)
    return {"h1": h1, "h2": h2, "h3": h3, "h2b": h2b}


def make_inv(root: Path, ln: dict):
    from osph.evidence.model import Finding, Investigation

    def flow(rel, src_line, sink_line, src, sink):
        return [{"file": rel, "line": src_line, "code": src, "role": "source"},
                {"file": rel, "line": sink_line, "code": sink, "role": "sink"}]

    inv = Investigation(project="werkzeug", target=str(root))
    inv.project_info = {"root": str(root), "commit_sha": "0f43c6ebd426" + "0" * 28}
    inv.findings = [
        Finding(title="Caminho controlado chega a open()", category="path-traversal",
                cwe="CWE-22", file="src/werkzeug/serving.py", line=ln["h1"],
                snippet="with open(path, 'w') as fh:", language="Python",
                rule_id="py.flow", security_area="input_validation", confidence="low",
                function="export_debug",
                flow=flow("src/werkzeug/serving.py", 4, ln["h1"],
                          "def export_debug(base_path, filename, content):",
                          "with open(path, 'w') as fh:"),
                context={"callers": [{"file": "src/werkzeug/app.py", "line": 9,
                                      "code": "export_debug(UPLOAD_DIR, request.args.get('name'), 'x')"}],
                         "neighbor_tests": [{"file": "tests/test_serving.py", "line": 3,
                                             "code": "def test_export_debug(tmp_path):"}],
                         "guards": []},
                potential_impact="escrita fora do diretório permitido"),
        Finding(title="Caminho controlado chega a open()", category="path-traversal",
                cwe="CWE-22", file="src/werkzeug/datastructures/file_storage.py",
                line=ln["h2"], snippet="with open(dst, 'wb') as fh:", language="Python",
                rule_id="py.flow", security_area="input_validation", confidence="low",
                function="save",
                flow=flow("src/werkzeug/datastructures/file_storage.py", 9, ln["h2"],
                          "def save(self, dst):", "with open(dst, 'wb') as fh:"),
                context={"callers": [{"file": "src/werkzeug/app.py", "line": 10,
                                      "code": "storage.save(os.path.join(UPLOAD_DIR, secure_filename(storage.filename)))"}],
                         "neighbor_tests": [{"file": "tests/test_serving.py", "line": 3,
                                             "code": "def test_export_debug(tmp_path):"}],
                         "guards": []},
                potential_impact="escrita arbitrária alegada"),
        Finding(title="Caminho controlado chega a os.unlink()", category="path-traversal",
                cwe="CWE-22", file="src/werkzeug/serving.py", line=ln["h3"],
                snippet="os.unlink(path)", language="Python", rule_id="py.flow",
                security_area="file_integrity", confidence="low", function="cleanup_temp",
                flow=flow("src/werkzeug/serving.py", 11, ln["h3"],
                          "def cleanup_temp(path):", "os.unlink(path)"),
                context={"callers": [{"file": "src/werkzeug/app.py", "line": 12,
                                      "code": "cleanup_temp(temp_path)"}],
                         "neighbor_tests": [{"file": "tests/test_serving.py", "line": 3,
                                             "code": "def test_export_debug(tmp_path):"}],
                         "guards": []},
                potential_impact="deleção arbitrária alegada"),
    ]
    return inv


class T22(unittest.TestCase):
    def setUp(self):
        fresh_home()

    def test_intent_reproduce_priority_not_tutorial_not_hunt_not_patch(self):
        from osph.core.intent import detect
        it = detect(ANA_MSG.format(h1=587))
        self.assertEqual(it.name, "reproduce_hypothesis", it)
        self.assertEqual(it.entities["reproduce_refs"]["slots"], [2, 3])
        self.assertEqual(it.entities["reproduce_refs"]["file_refs"],
                         [{"file": "serving.py", "line": 587}])
        self.assertEqual(detect("reproduz a hipótese 1 pra ver se confirma").name,
                         "reproduce_hypothesis")
        self.assertEqual(detect("testa as três hipóteses agora").name, "reproduce_hypothesis")
        # pergunta teórica e plano de PoC em hunt assertiva NÃO executam
        self.assertNotEqual(detect("como reproduzir uma hipótese?").name, "reproduce_hypothesis")
        hunt = detect("Seja assertiva. Analisa só código de produção, traz no máximo 3 "
                      "hipóteses ranqueadas, com plano de PoC local reproduzível. "
                      "Não confirma sem log real.")
        self.assertEqual(hunt.name, "analyze", hunt)
        self.assertEqual(detect("desenvolva a correção desse item").name, "develop_patch")
        self.assertEqual(detect("voce encontrou alguma coisa").name, "q_findings")

    def test_transcript_executes_keeps_h1_h2_h3_verdicts(self):
        root = Path(tempfile.mkdtemp())
        ln = werkzeug_fixture(root)
        inv = make_inv(root, ln)
        e, ui = engine(auto_confirm=True)
        e.inv = inv
        e.session.context["investigation_id"] = inv.id
        inv.save(e.db)
        # hipóteses exibidas numa sessão anterior ficam congeladas (H1/H2/H3);
        # na 2.3 o save(dst) já nem sobe ao topo, mas referência antiga não troca
        from osph.method import freeze_displayed
        freeze_displayed(inv, inv.findings)
        shown = inv.stats["displayed_hypotheses"]
        self.assertEqual([d["line"] for d in shown], [ln["h1"], ln["h2"], ln["h3"]], shown)
        # ranking muda depois: novo item que viraria topo NÃO pode trocar a H3
        from osph.evidence.model import Finding
        inv.findings.append(Finding(
            title="Caminho controlado chega a open()", category="path-traversal", cwe="CWE-22",
            file="src/werkzeug/datastructures/file_storage.py", line=ln["h2b"],
            snippet="self.stream.close()", language="Python", rule_id="py.flow",
            security_area="input_validation", confidence="high", function="close",
            flow=[{"file": "src/werkzeug/datastructures/file_storage.py", "line": 1,
                   "code": "x", "role": "source"},
                  {"file": "src/werkzeug/datastructures/file_storage.py", "line": ln["h2b"],
                   "code": "self.stream.close()", "role": "sink"}],
            context={"callers": [1], "neighbor_tests": [1], "guards": []},
            potential_impact="ruído novo"))
        ui.out.clear()
        e.handle(ANA_MSG.format(h1=ln["h1"]))
        out = "\n".join(ui.out)
        # executou, não tutorial nem só listagem
        for bad in ("Clone o repositório", "Próximos passos recomendados", "próximo passo: Ler função"):
            self.assertNotIn(bad, out)
        # mantém referências exibidas, H3 continua unlink
        self.assertIn(f"Hipótese 1 — `src/werkzeug/serving.py:{ln['h1']}`", out)
        self.assertIn(f"Hipótese 2 — `src/werkzeug/datastructures/file_storage.py:{ln['h2']}`", out)
        self.assertIn(f"Hipótese 3 — `src/werkzeug/serving.py:{ln['h3']}`", out)
        self.assertNotIn(f"Hipótese 3 — `src/werkzeug/datastructures/file_storage.py:{ln['h2b']}`", out)
        # função inteira, chamadores, guard, controle
        self.assertIn("def export_debug(base_path, filename, content):", out)
        self.assertIn("def save(self, dst):", out)
        self.assertIn("def cleanup_temp(path):", out)
        self.assertIn("request.args.get('name')", out)
        self.assertIn("Quem controla o caminho", out)
        # log real por hipótese
        self.assertGreaterEqual(out.count("exit code:"), 3, out)
        self.assertGreaterEqual(out.count("log sha256:"), 3, out)
        self.assertIn("OSPH_TRAVERSAL_REPRODUCED", out)
        self.assertIn("OSPH_GUARD_BLOCKED", out)
        # vereditos únicos fundamentados
        self.assertIn("Veredito único: REPRODUCED", out)
        self.assertGreaterEqual(out.count("Veredito único: DESCARTADO"), 2, out)
        self.assertIn("NÃO ENVIAR", out)  # duplicata/impacto ainda bloqueiam
        # estado promovido só na H1 reproduzida de verdade
        self.assertEqual(inv.findings[0].state, "REPRODUCED")
        self.assertNotEqual(inv.findings[1].state, "REPRODUCED")
        self.assertNotEqual(inv.findings[2].state, "REPRODUCED")
        self.assertTrue(inv.poc_runs)
        self.assertTrue(all(r.get("log_sha256") for r in inv.poc_runs))
        # original intocado pelo harness
        self.assertFalse((root / "_osph_repro_harness.py").exists())

    def test_safe_join_guard_discarded_and_unknown_control_inconclusive(self):
        from osph.evidence.model import Finding, Investigation
        from osph.reproduce import reproduce_hypotheses
        root = Path(tempfile.mkdtemp())
        ln = werkzeug_fixture(root)
        inv = Investigation(project="werkzeug", target=str(root))
        inv.project_info = {"root": str(root)}
        inv.findings = [
            Finding(title="safe_join a provar", category="path-traversal", cwe="CWE-22",
                    file="src/werkzeug/utils.py", line=8, snippet="final = os.path.join(directory, *pathnames)",
                    language="Python", rule_id="py.flow", confidence="low", function="safe_join",
                    flow=[{"file": "src/werkzeug/utils.py", "line": 7, "code": "def safe_join", "role": "source"},
                          {"file": "src/werkzeug/utils.py", "line": 8, "code": "os.path.join", "role": "sink"}],
                    potential_impact="escape alegado"),
            Finding(title="unlink sem chamador", category="path-traversal", cwe="CWE-22",
                    file="src/werkzeug/serving.py", line=ln["h3"], snippet="os.unlink(path)",
                    language="Python", rule_id="py.flow", confidence="low", function="cleanup_temp",
                    flow=[{"file": "src/werkzeug/serving.py", "line": 11, "code": "def cleanup_temp", "role": "source"},
                          {"file": "src/werkzeug/serving.py", "line": ln["h3"], "code": "os.unlink(path)", "role": "sink"}],
                    potential_impact="deleção alegada"),
        ]
        # sem chamadores registrados e app.py chama cleanup_temp com tempfile:
        # remove o chamador interno para simular controle desconhecido
        (root / "src" / "werkzeug" / "app.py").write_text("# sem chamadores\n")
        results = reproduce_hypotheses(inv, root, {"slots": [1, 2], "file_refs": [],
                                                   "all_displayed": False})
        self.assertEqual(results[0]["verdict"], "DESCARTADO", results[0])
        self.assertIn("OSPH_GUARD_BLOCKED", results[0]["execution"]["stdout"])
        self.assertEqual(results[1]["verdict"], "INCONCLUSIVO", results[1])
        self.assertNotEqual(inv.findings[1].state, "REPRODUCED")

    def test_unresolved_slot_not_substituted_and_not_run(self):
        from osph.reproduce import format_results, reproduce_hypotheses
        root = Path(tempfile.mkdtemp())
        ln = werkzeug_fixture(root)
        inv = make_inv(root, ln)
        results = reproduce_hypotheses(inv, root, {"slots": [9], "file_refs": [],
                                                   "all_displayed": False})
        self.assertEqual(results[0]["verdict"], "INCONCLUSIVO")
        self.assertEqual(results[0]["execution"]["status"], "NOT RUN")
        out = format_results(inv, results)
        self.assertIn("não substituí por outro item", out)
        self.assertIn("NOT RUN", out)


if __name__ == "__main__":
    unittest.main()

"""Regressão 2.3 — H1/H3 werkzeug ficaram INCONCLUSIVO por dependência pytest.

H1 make_ssl_devcert (base_path do desenvolvedor) e H3 FileMultiDict.add_file
(builder de teste) são por design; H2 FileStorage.save(dst) já era descartado
por harness. Falha de suíte não decide veredito de segurança.
"""
import tempfile
import unittest
from pathlib import Path

from helpers import fresh_home


def fixture(root: Path) -> dict:
    pkg = root / "src" / "werkzeug"
    (pkg / "datastructures").mkdir(parents=True)
    serving = (
        "def make_ssl_devcert(base_path, host=None, cn=None):\n"
        "    \"\"\"Creates an SSL key for development.\n\n"
        "    :param base_path: the path to the certificate and key. The extension\n"
        "                      ``.crt`` is added for the certificate, ``.key`` is\n"
        "                      added for the key.\n"
        "    \"\"\"\n"
        "    cert_file = f'{base_path}.crt'\n"
        "    pkey_file = f'{base_path}.key'\n"
        "    with open(cert_file, 'wb') as f:\n"
        "        f.write(b'cert')\n"
        "    with open(pkey_file, 'wb') as f:\n"
        "        f.write(b'key')\n"
        "    return cert_file, pkey_file\n")
    (pkg / "serving.py").write_text(serving)
    storage = (
        "import io, os\n\n\n"
        "class FileStorage:\n"
        "    def __init__(self, stream=None, filename=None):\n"
        "        self.stream = stream or io.BytesIO()\n"
        "        self.filename = filename\n\n"
        "    def save(self, dst):\n"
        "        \"\"\"Save the file to a path or file object.\n\n"
        "        :param dst: The location to write to. If the path comes from\n"
        "                    untrusted input, pass it through secure_filename first.\n"
        "        \"\"\"\n"
        "        with open(dst, 'wb') as f_dst:\n"
        "            f_dst.write(self.stream.read())\n\n\n"
        "class FileMultiDict:\n"
        "    def add_file(self, name, file, filename=None, content_type=None):\n"
        "        \"\"\"Add a file to the given key. Can be passed a filename or IO\n"
        "        object, which will construct a FileStorage object.\n"
        "        \"\"\"\n"
        "        if isinstance(file, (str, os.PathLike)):\n"
        "            if filename is None:\n"
        "                filename = os.fspath(file)\n"
        "            file_obj = open(file, 'rb')\n"
        "        else:\n"
        "            file_obj = file\n"
        "        return FileStorage(file_obj, filename, name)\n")
    (pkg / "datastructures" / "file_storage.py").write_text(storage)
    (pkg / "test.py").write_text(
        "class EnvironBuilder:\n"
        "    def __init__(self):\n"
        "        self.files = None\n\n"
        "    def add(self, key, value):\n"
        "        self.files.add_file(key, value)\n")
    (pkg / "app.py").write_text(
        "import os\n"
        "class _Req:\n    args = {}\nrequest = _Req()\n\n"
        "def export_debug(base_path, filename, content):\n"
        "    path = os.path.join(base_path, filename)\n"
        "    with open(path, 'w', encoding='utf-8') as fh:\n"
        "        fh.write(content)\n"
        "    return path\n\n"
        "def view():\n"
        "    return export_debug('/tmp/uploads', request.args.get('name'), 'x')\n")
    tests = root / "tests"
    tests.mkdir()
    (tests / "conftest.py").write_text("import ephemeral_port_reserve\n")
    (tests / "test_serving.py").write_text(
        "from werkzeug.serving import make_ssl_devcert\n\n"
        "def test_make_ssl_devcert(tmp_path):\n"
        "    assert make_ssl_devcert(str(tmp_path / 'dev'))\n")
    (tests / "test_test.py").write_text(
        "def test_add_file(builder):\n"
        "    builder.files.add_file('data', 'x.txt')\n")
    (tests / "test_datastructures.py").write_text(
        "def test_save(storage, tmp_path):\n"
        "    storage.save(tmp_path / 'out.bin')\n")
    sl = serving.splitlines(); fl = storage.splitlines(); al = (pkg / "app.py").read_text().splitlines()
    return {
        "h1": next(i for i, l in enumerate(sl, 1) if "open(pkey_file" in l),
        "h2": next(i for i, l in enumerate(fl, 1) if "open(dst" in l),
        "h3": next(i for i, l in enumerate(fl, 1) if "open(file" in l),
        "remote": next(i for i, l in enumerate(al, 1) if "open(path" in l),
    }


def finding(title, file, line, function, snippet):
    from osph.evidence.model import Finding
    return Finding(title=title, category="path-traversal", cwe="CWE-22", file=file,
                   line=line, snippet=snippet, language="Python", rule_id="py.flow",
                   security_area="input_validation", confidence="low", function=function,
                   flow=[{"file": file, "line": max(1, line - 3), "code": f"def {function}",
                          "role": "source"},
                         {"file": file, "line": line, "code": snippet, "role": "sink"}],
                   potential_impact="path traversal alegado")


class T23(unittest.TestCase):
    def setUp(self):
        fresh_home()

    def test_h1_h2_h3_descartados_apesar_pytest_dep_faltando(self):
        from osph.evidence.model import Investigation
        from osph.method import freeze_displayed, load_feedback, noise_findings, top_hypotheses
        from osph.reproduce import format_results, reproduce_hypotheses
        root = Path(tempfile.mkdtemp())
        ln = fixture(root)
        inv = Investigation(project="werkzeug", target=str(root))
        inv.project_info = {"root": str(root), "commit_sha": "0f43c6ebd426" + "0" * 28}
        inv.findings = [
            finding("Caminho controlado chega a open()", "src/werkzeug/serving.py",
                    ln["h1"], "make_ssl_devcert", "with open(pkey_file, 'wb') as f:"),
            finding("Caminho controlado chega a open()",
                    "src/werkzeug/datastructures/file_storage.py",
                    ln["h2"], "save", "with open(dst, 'wb') as f_dst:"),
            finding("Caminho controlado chega a open()",
                    "src/werkzeug/datastructures/file_storage.py",
                    ln["h3"], "add_file", "file_obj = open(file, 'rb')"),
        ]
        freeze_displayed(inv, inv.findings)
        results = reproduce_hypotheses(inv, root, {"slots": [1, 2, 3], "file_refs": [],
                                                   "all_displayed": False})
        self.assertEqual([r["verdict"] for r in results],
                         ["DESCARTADO", "DESCARTADO", "DESCARTADO"], results)
        patterns = [(r["control"]["semantic"] or {}).get("pattern") for r in results]
        self.assertEqual(patterns, ["devcert_developer_path", "save_dst_application",
                                    "test_builder_add_file"], patterns)
        # H1/H3: suíte falhou por dependência, registrada separada; fallback decidiu
        for r in (results[0], results[2]):
            self.assertEqual(r["execution"]["outcome"], "semantic_by_design", r)
            self.assertIn("OSPH_SEMANTIC_BY_DESIGN", r["execution"]["stdout"])
            suite = r["execution"]["suite_failure"]
            suite_log = (suite.get("stderr") or "") + (suite.get("stdout") or "")
            self.assertTrue("ephemeral_port_reserve" in suite_log
                            or "No module named pytest" in suite_log, suite_log)
            self.assertTrue(r["control"]["semantic"]["evidence"])
        # H2 continua descartado pelo harness real
        self.assertEqual(results[1]["execution"]["outcome"], "blocked")
        self.assertIn("OSPH_GUARD_BLOCKED", results[1]["execution"]["stdout"])
        # chamadores: definição separada, H3 sem produção e com suporte a teste
        h1ctx, h3ctx = results[0]["context"], results[2]["context"]
        self.assertEqual(h1ctx["definition"]["purpose"], "definição")
        self.assertNotIn(h1ctx["definition"]["line"],
                         [c["line"] for c in h1ctx["callers"]
                          if c["file"] == "src/werkzeug/serving.py"])
        self.assertEqual(h3ctx["production_callers"], [], h3ctx)
        self.assertTrue(any(c["file"] == "src/werkzeug/test.py"
                            for c in h3ctx["test_support_callers"]), h3ctx)
        # adversarial estruturado + envio bloqueado
        for r in results:
            adv = r["adversarial"]
            for key in ("contract_or_promise", "source", "sink", "guards", "control",
                        "impact", "duplicate", "missing_evidence", "decision", "send_decision"):
                self.assertIn(key, adv)
            self.assertEqual(adv["send_decision"], "NÃO ENVIAR")
        out = format_results(inv, results)
        self.assertIn("Definição (não é chamador)", out)
        self.assertIn("falha de suíte separada", out)
        self.assertIn("Raciocínio adversarial estruturado", out)
        self.assertIn("NÃO ENVIAR", out)
        # aprendizado local + ranking futuro sem ruído no topo
        recorded = {r.get("pattern") for r in load_feedback()}
        self.assertTrue({"devcert_developer_path", "save_dst_application",
                         "test_builder_add_file"} <= recorded, recorded)
        self.assertEqual(top_hypotheses(inv, 3), [])
        self.assertEqual(len(noise_findings(inv)), 3)
        self.assertTrue(all(f.score <= 20 for f in inv.findings), [f.score for f in inv.findings])

    def test_variante_remota_continua_reproduced_e_citacao_falsa_rejeitada(self):
        from osph.evidence.model import Investigation
        from osph.method import _validate_citation, freeze_displayed, semantic_discard_pattern
        from osph.reproduce import reproduce_hypotheses
        root = Path(tempfile.mkdtemp())
        ln = fixture(root)
        inv = Investigation(project="werkzeug", target=str(root))
        inv.project_info = {"root": str(root), "commit_sha": "a" * 40}
        f = finding("Caminho controlado chega a open()", "src/werkzeug/app.py",
                    ln["remote"], "export_debug", "with open(path, 'w') as fh:")
        f.context = {"callers": [{"file": "src/werkzeug/app.py", "line": ln["remote"] + 5,
                                  "code": "export_debug('/tmp/uploads', request.args.get('name'), 'x')",
                                  "purpose": "produção"}]}
        inv.findings = [f]
        freeze_displayed(inv, [f])
        results = reproduce_hypotheses(inv, root, {"slots": [1], "file_refs": [],
                                                   "all_displayed": False})
        self.assertEqual(results[0]["verdict"], "REPRODUCED", results[0])
        self.assertIn("OSPH_TRAVERSAL_REPRODUCED", results[0]["execution"]["stdout"])
        self.assertEqual(semantic_discard_pattern(f), "")
        ok, why, _ = _validate_citation(root, {
            "file": "src/werkzeug/app.py", "line": ln["remote"],
            "quote": "trecho inventado que nao existe"})
        self.assertFalse(ok)
        self.assertIn("trecho citado não existe", why)


if __name__ == "__main__":
    unittest.main()

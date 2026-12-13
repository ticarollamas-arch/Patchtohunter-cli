"""Benchmark sintético local/autorizado do OSPH 2.3.

Mede, sem dados sensíveis e sem rede, se o método detecta/reproduz casos
positivos estilo P1/P2 e descarta negativos por design/duplicado/documentado/
sem impacto. Resultado sintético NÃO promete achar P1 em projeto real onde
não houver vulnerabilidade; é regressão de comportamento, não prova de
cobertura do mundo real.
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from .analysis.engine import analyze_file
from .evidence.model import Finding, Investigation
from .method import freeze_displayed, load_local_issues, noise_findings, top_hypotheses
from .reproduce import reproduce_hypotheses


def _write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def _project(root: Path) -> None:
    _write(root, "src/files.py",
           "import os\n\n"
           "def export_file(base_path, filename, content):\n"
           "    path = os.path.join(base_path, filename)\n"
           "    with open(path, 'w', encoding='utf-8') as fh:\n"
           "        fh.write(content)\n"
           "    return path\n\n"
           "def view(request):\n"
           "    return export_file('/tmp/allowed', request.args.get('name'), 'x')\n")
    _write(root, "src/archive.py",
           "import os\n\n"
           "def extract_member(base_path, filename, content):\n"
           "    path = os.path.join(base_path, filename)\n"
           "    with open(path, 'w', encoding='utf-8') as fh:\n"
           "        fh.write(content)\n"
           "    return path\n\n"
           "def upload(request):\n"
           "    member = request.files.get('archive')\n"
           "    return extract_member('/tmp/allowed', member.filename, 'x')\n")
    _write(root, "src/auth.py",
           "# Only admin must access; never allow non-admin after revoke\n"
           "def extend_session(user):\n"
           "    return True\n\n"
           "def check(user):\n"
           "    if not user.admin:\n"
           "        extend_session(user)\n"
           "        return True\n"
           "    return True\n\n"
           "def view(request):\n"
           "    return check(request.session_user)\n")
    _write(root, "src/deserialize.py",
           "import pickle\n\n"
           "def load_payload(data):\n"
           "    return pickle.loads(data)\n\n"
           "def view(request):\n"
           "    return load_payload(request.data)\n")
    _write(root, "src/serving.py",
           "def make_ssl_devcert(base_path, host=None, cn=None):\n"
           "    \"\"\"Creates an SSL key for development.\n\n"
           "    :param base_path: the path to the certificate and key.\n"
           "    \"\"\"\n"
           "    cert_file = f'{base_path}.crt'\n"
           "    pkey_file = f'{base_path}.key'\n"
           "    with open(cert_file, 'wb') as f:\n"
           "        f.write(b'cert')\n"
           "    with open(pkey_file, 'wb') as f:\n"
           "        f.write(b'key')\n"
           "    return cert_file, pkey_file\n")
    _write(root, "src/file_storage.py",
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
           "        \"\"\"Add a file to the given key, which will construct a\n"
           "        FileStorage object.\n"
           "        \"\"\"\n"
           "        if isinstance(file, (str, os.PathLike)):\n"
           "            file_obj = open(file, 'rb')\n"
           "        else:\n"
           "            file_obj = file\n"
           "        return FileStorage(file_obj, filename, name)\n")
    _write(root, "src/test.py",
           "class EnvironBuilder:\n"
           "    def add(self, key, value):\n"
           "        self.files.add_file(key, value)\n")
    _write(root, "src/utils.py",
           "import os\n\n"
           "def safe_join(directory, filename):\n"
           "    final = os.path.join(directory, filename)\n"
           "    if not os.path.abspath(final).startswith(os.path.abspath(directory)):\n"
           "        raise ValueError('escape')\n"
           "    return final\n")
    _write(root, "src/multipart.py",
           "def parse_multipart(data):\n"
           "    return data.split(b'\\r\\n')\n")
    _write(root, ".github/workflows/lock.yaml",
           "# only maintainers must lock; never allow stale issues to continue\n"
           "name: lock\non: schedule\n")
    _write(root, "issues.json", json.dumps([
        {"id": 10, "title": "auth bypass already fixed", "labels": ["security"], "pr": 99}]))
    _write(root, "tests/conftest.py", "import ephemeral_port_reserve\n")
    _write(root, "tests/test_serving.py",
           "def test_make_ssl_devcert(tmp_path):\n    assert tmp_path\n")
    _write(root, "tests/test_test.py",
           "def test_add_file(builder):\n    builder.files.add_file('data', 'x.txt')\n")


def _finding_from_detected(root: Path, rel: str, function: str,
                           caller_code: str) -> Finding | None:
    text = (root / rel).read_text(errors="ignore")
    found, _ = analyze_file(root / rel, rel, text, "Python")
    hit = next((x for x in found if x.get("function") == function), None)
    if not hit:
        return None
    return Finding(
        title=hit["title"], category=hit["category"], cwe=hit["cwe"], file=hit["file"],
        line=hit["line"], snippet=hit["snippet"], language="Python",
        rule_id=hit["rule_id"], security_area=hit.get("security_area", ""),
        confidence=hit.get("confidence", "low"), function=function,
        flow=hit.get("flow") or [],
        context={"callers": [{"file": rel, "line": hit["line"] + 4,
                              "code": caller_code, "purpose": "produção"}],
                 "guards": [], "neighbor_tests": []},
        potential_impact=hit.get("potential_impact", ""))


def _manual(rel: str, line: int, function: str, snippet: str,
            category: str = "path-traversal", cwe: str = "CWE-22") -> Finding:
    return Finding(title="Caminho controlado chega a sink", category=category, cwe=cwe,
                   file=rel, line=line, snippet=snippet, language="Python",
                   rule_id="py.flow", security_area="input_validation",
                   confidence="low", function=function,
                   flow=[{"file": rel, "line": max(1, line - 3),
                          "code": f"def {function}", "role": "source"},
                         {"file": rel, "line": line, "code": snippet, "role": "sink"}],
                   potential_impact="alegado no benchmark")


def _line(root: Path, rel: str, needle: str) -> int:
    lines = (root / rel).read_text(errors="ignore").splitlines()
    return next(i for i, line in enumerate(lines, 1) if needle in line)


def _reproduce(root: Path, finding: Finding) -> dict:
    inv = Investigation(project="benchmark-sintetico", target=str(root))
    inv.project_info = {"root": str(root), "commit_sha": "b" * 40}
    inv.findings = [finding]
    freeze_displayed(inv, [finding])
    return reproduce_hypotheses(inv, root, {"slots": [1], "file_refs": [],
                                            "all_displayed": False})[0]


def run_benchmark() -> dict:
    root = Path(tempfile.mkdtemp(prefix="osph-benchmark-"))
    _project(root)
    cases: list[dict] = []

    positives = [
        ("P1 path traversal remoto sem guard", "src/files.py", "export_file",
         "export_file('/tmp/allowed', request.args.get('name'), 'x')"),
        ("P1/P2 zip-slip/parser membro de arquivo remoto", "src/archive.py",
         "extract_member", "extract_member('/tmp/allowed', member.filename, 'x')"),
        ("P1/P2 auth bypass lógico promessa-vs-código", "src/auth.py", "check",
         "check(request.session_user)"),
        ("P1/P2 desserialização de dado remoto", "src/deserialize.py", "load_payload",
         "load_payload(request.data)"),
    ]
    for name, rel, fn, caller in positives:
        finding = _finding_from_detected(root, rel, fn, caller)
        detected = finding is not None
        result = _reproduce(root, finding) if finding else {"verdict": "NOT DETECTED"}
        cases.append({"name": name, "expected": "positive", "detected": detected,
                      "reproduced": result["verdict"] == "REPRODUCED",
                      "discarded": result["verdict"] == "DESCARTADO",
                      "verdict": result["verdict"]})

    negatives = [
        ("N devcert caminho do desenvolvedor",
         _manual("src/serving.py", _line(root, "src/serving.py", "open(pkey_file"),
                 "make_ssl_devcert", "with open(pkey_file, 'wb') as f:")),
        ("N add_file builder de teste",
         _manual("src/file_storage.py", _line(root, "src/file_storage.py", "open(file"),
                 "add_file", "file_obj = open(file, 'rb')")),
        ("N save dst escolhido pela aplicação",
         _manual("src/file_storage.py", _line(root, "src/file_storage.py", "open(dst"),
                 "save", "with open(dst, 'wb') as f_dst:")),
        ("N safe_join com guard de confinamento",
         _manual("src/utils.py", _line(root, "src/utils.py", "os.path.join"),
                 "safe_join", "final = os.path.join(directory, filename)")),
    ]
    for name, finding in negatives:
        result = _reproduce(root, finding)
        cases.append({"name": name, "expected": "negative", "detected": True,
                      "reproduced": result["verdict"] == "REPRODUCED",
                      "discarded": result["verdict"] == "DESCARTADO",
                      "verdict": result["verdict"]})

    # Duplicado: issue-first offline com PR = descartar antes de investigar.
    issues = load_local_issues(root)["issues"]
    dup_discarded = bool(issues and issues[0]["action"].startswith("descartar"))
    cases.append({"name": "N duplicado com PR público", "expected": "negative",
                  "detected": True, "reproduced": False, "discarded": dup_discarded,
                  "verdict": "DESCARTADO" if dup_discarded else "INCONCLUSIVO"})

    # Documentado/por design: triagem IA rebaixa e sai do topo.
    inv = Investigation(project="benchmark-sintetico", target=str(root))
    doc = _manual("src/multipart.py", 2, "parse_multipart", "return data.split(b'\\r\\n')",
                  category="parser", cwe="CWE-20")
    doc.reviewer = {"ai_triage": {"verdict": "por_design",
                                  "motivo": "compatibilidade documentada, sem impacto"}}
    inv.findings = [doc]
    doc_discarded = top_hypotheses(inv, 3) == [] and len(noise_findings(inv)) == 1
    cases.append({"name": "N documentado/por design sem impacto", "expected": "negative",
                  "detected": True, "reproduced": False, "discarded": doc_discarded,
                  "verdict": "DESCARTADO" if doc_discarded else "INCONCLUSIVO"})

    # Sem impacto/fora de produção: workflow nunca vira hipótese forte.
    inv = Investigation(project="benchmark-sintetico", target=str(root))
    wf = _manual(".github/workflows/lock.yaml", 2, "", "name: lock",
                 category="promise-vs-code", cwe="CWE-862")
    inv.findings = [wf]
    wf_discarded = top_hypotheses(inv, 3) == [] and len(noise_findings(inv)) == 1
    cases.append({"name": "N workflow/sem impacto fora de produção", "expected": "negative",
                  "detected": True, "reproduced": False, "discarded": wf_discarded,
                  "verdict": "DESCARTADO" if wf_discarded else "INCONCLUSIVO"})

    pos = [c for c in cases if c["expected"] == "positive"]
    neg = [c for c in cases if c["expected"] == "negative"]
    metrics = {
        "positives_total": len(pos),
        "positives_detected": sum(c["detected"] for c in pos),
        "positives_reproduced": sum(c["reproduced"] for c in pos),
        "negatives_total": len(neg),
        "negatives_discarded": sum(c["discarded"] for c in neg),
        "false_positives": sum(c["reproduced"] or not c["discarded"] for c in neg),
        "false_negatives": sum(not c["detected"] for c in pos),
        "not_reproduced_positives": sum(c["detected"] and not c["reproduced"] for c in pos),
    }
    metrics["detection_recall"] = (metrics["positives_detected"] / len(pos)) if pos else 0
    metrics["negative_discard_rate"] = (metrics["negatives_discarded"] / len(neg)) if neg else 0
    return {"benchmark": "OSPH 2.3 sintético local/autorizado, sem rede",
            "cases": cases, "metrics": metrics,
            "limitations": [
                "Casos sintéticos pequenos e conhecidos; não mede cobertura em projeto real.",
                "Não promete achar P1/P2 onde não houver vulnerabilidade.",
                "Desserialização prova aceitação de objeto sintético benigno, não execução de código.",
                "Auth bypass prova lógica sintética não-admin, não impacto em aplicação real.",
            ]}


def render_benchmark(result: dict) -> str:
    m = result["metrics"]
    lines = [f"# {result['benchmark']}", "",
             f"Positivos: detectados {m['positives_detected']}/{m['positives_total']} · "
             f"reproduzidos {m['positives_reproduced']}/{m['positives_total']}",
             f"Negativos: descartados {m['negatives_discarded']}/{m['negatives_total']}",
             f"Falsos positivos: {m['false_positives']} · falsos negativos (detecção): "
             f"{m['false_negatives']} · positivos detectados não reproduzidos: "
             f"{m['not_reproduced_positives']}",
             f"Recall de detecção sintético: {m['detection_recall']:.0%} · "
             f"descarte de negativos: {m['negative_discard_rate']:.0%}", ""]
    for c in result["cases"]:
        lines.append(f"- [{c['expected']}] {c['name']}: detectado={c['detected']} "
                     f"reproduzido={c['reproduced']} descartado={c['discarded']} "
                     f"veredito={c['verdict']}")
    lines += ["", "Limitações:"] + [f"- {x}" for x in result["limitations"]]
    return "\n".join(lines)

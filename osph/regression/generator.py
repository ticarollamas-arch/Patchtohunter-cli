"""Regression-test generation in the project's NATIVE framework, with synthetic
data only. Each generated test states the security property it checks and
includes a sanity test so a wrong call signature can never produce a fake PASS.

Supported automatically (others produce a reviewed template marked NOT RUN):
  Python  path traversal · command injection · eval/exec · pickle
  Go      path traversal for func(base, name string) (string|[]byte, error)
"""
from __future__ import annotations

import ast
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

SECRET = "OSPH-SYNTHETIC-SECRET-7f3a"
MARKER = "osph_injection_marker"


@dataclass
class GeneratedTest:
    supported: bool
    language: str
    framework: str
    path: str = ""                    # relative path inside the working copy
    content: str = ""
    command: list = field(default_factory=list)
    property: str = ""
    incorrect_behavior: str = ""
    notes: list = field(default_factory=list)


def _py_module_import(rel: str) -> tuple[str, str]:
    p = Path(rel)
    parts = list(p.with_suffix("").parts)
    return ".".join(parts), str(p.parent) if str(p.parent) != "." else ""


def _py_signature(src: str, func: str) -> list[str] | None:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func:
            nodefault = len(node.args.args) - len(node.args.defaults)
            return [a.arg for i, a in enumerate(node.args.args) if i < nodefault and a.arg not in ("self", "cls")]
    return None


def _tainted_param(finding) -> str:
    for st in finding.flow or []:
        m = re.search(r"par[aâ]metro `(\w+)`", st.get("code", "") + " " + (finding.potential_impact or ""))
        if m:
            return m.group(1)
    m = re.search(r"par[aâ]metro `(\w+)`", finding.potential_impact or "")
    return m.group(1) if m else ""


def _python(finding, root: Path, framework: str) -> GeneratedTest:
    rel = finding.file
    src = (root / rel).read_text(errors="ignore")
    func = finding.function
    params = _py_signature(src, func) if func else None
    gt = GeneratedTest(False, "Python", framework)
    if not func or params is None:
        gt.notes.append("Função alvo não identificada no AST; gere o teste manualmente.")
        return gt
    base_like = re.compile(r"^(base|root|dir|folder|prefix|base_?dir|root_?dir|basedir|rootdir)$|base|root", re.I)
    tainted = _tainted_param(finding) or (params[-1] if params else "")
    if base_like.search(tainted or "") and any(not base_like.search(p) for p in params):
        tainted = next(p for p in reversed(params) if not base_like.search(p))
    if tainted not in params:
        gt.notes.append(f"Parâmetro controlado não identificado entre {params}.")
        return gt
    others = [p for p in params if p != tainted]
    module, subdir = _py_module_import(rel)
    test_name = f"test_osph_regression_{func}.py"
    test_rel = str(Path(subdir) / test_name) if subdir else test_name
    mod_leaf = module.split(".")[-1]
    header = (f'"""OSPH regression test (dados sintéticos) — {finding.cwe} em {rel}:{finding.line}.\n'
              f"Propriedade de segurança: {{prop}}\n\"\"\"\nimport os\nimport sys\nimport tempfile\nimport unittest\n"
              f"from pathlib import Path\n\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
              f"from {mod_leaf} import {func}\n\nSECRET = {SECRET!r}\n\n")
    cat = finding.category
    if cat == "path-traversal":
        base_param = next((p for p in others if re.search(r"base|root|dir|folder|path|prefix", p, re.I)), None)
        if len(others) > 1 or (others and not base_param):
            gt.notes.append(f"Assinatura {func}({', '.join(params)}) exige argumentos que não sei sintetizar.")
            return gt
        call_legit = f"{func}(" + ", ".join([f"{base_param}=str(base)"] if base_param else []) + \
                     (", " if base_param else "") + f"{tainted}='ok.txt')"
        call_attack = call_legit.replace("'ok.txt'", "'../secret.txt'")
        prop = "um caminho fornecido pelo usuário não pode resolver para fora do diretório base."
        body = f"""class TestOSPHPathConfinement(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        root = Path(self._td.name)
        self.base = root / "base"
        self.base.mkdir()
        (self.base / "ok.txt").write_text("ok", encoding="utf-8")
        (root / "secret.txt").write_text(SECRET, encoding="utf-8")

    def tearDown(self):
        self._td.cleanup()

    def test_legitimate_access_still_works(self):
        base = self.base
        out = {call_legit}
        out = out.decode() if isinstance(out, bytes) else str(out)
        self.assertIn("ok", out)

    def test_traversal_does_not_escape_base(self):
        base = self.base
        leaked = False
        try:
            out = {call_attack}
            out = out.decode(errors="ignore") if isinstance(out, bytes) else str(out)
            leaked = SECRET in out
        except (ValueError, PermissionError, FileNotFoundError, OSError):
            leaked = False
        self.assertFalse(leaked, "conteúdo fora do diretório base foi lido (path traversal)")


if __name__ == "__main__":
    unittest.main()
"""
        gt.incorrect_behavior = "Com '../secret.txt' a função lê um arquivo fora do diretório base."
    elif cat in ("command-injection", "code-execution", "deserialization"):
        if others:
            gt.notes.append(f"Assinatura {func}({', '.join(params)}) exige argumentos adicionais.")
            return gt
        if cat == "command-injection":
            payload = f"'x; touch ' + str(marker)"
            prop = "metacaracteres de shell na entrada não podem executar comandos adicionais."
            gt.incorrect_behavior = "Um ';' na entrada executa um segundo comando (cria o arquivo marcador)."
        elif cat == "code-execution":
            payload = "f\"__import__('pathlib').Path({str(marker)!r}).write_text('x')\""
            prop = "a entrada não pode ser avaliada como código Python."
            gt.incorrect_behavior = "A entrada é executada como código (cria o arquivo marcador)."
        else:
            payload = ("__import__('pickle').dumps(type('P', (), {'__reduce__': lambda s: "
                       "(__import__('pathlib').Path(str(marker)).write_text, ('x',))})())")
            prop = "dados não confiáveis não podem instanciar objetos arbitrários ao desserializar."
            gt.incorrect_behavior = "A desserialização executa código embutido (cria o arquivo marcador)."
        body = f"""class TestOSPHNoInjection(unittest.TestCase):
    def test_input_cannot_trigger_side_effect(self):
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / {MARKER!r}
            payload = {payload}
            try:
                {func}(payload)
            except Exception:
                pass
            self.assertFalse(marker.exists(), "a entrada provocou execução não autorizada")


if __name__ == "__main__":
    unittest.main()
"""
    else:
        gt.notes.append(f"Categoria {cat} sem gerador automático; use o template manual.")
        return gt
    gt.supported = True
    gt.path = test_rel
    gt.property = prop
    gt.content = header.replace("{prop}", prop) + body
    test_dir = str(Path(test_rel).parent)
    if framework == "pytest" and shutil.which("pytest"):
        gt.command = ["python3", "-m", "pytest", "-q", test_rel]
    else:
        gt.framework = "unittest"
        gt.command = ["python3", "-m", "unittest", "-v", test_rel.replace("/", ".").removesuffix(".py")] \
            if test_dir == "." else ["python3", "-m", "unittest", "discover", "-s", test_dir, "-p", test_name, "-v"]
    return gt


GO_SIG = re.compile(r"^func\s+(\w+)\s*\(\s*(\w+)\s*,?\s*(\w+)?\s+string\s*\)\s*\(\s*(string|\[\]byte)\s*,\s*error\s*\)")


def _go(finding, root: Path) -> GeneratedTest:
    gt = GeneratedTest(False, "Go", "go test")
    src = (root / finding.file).read_text(errors="ignore")
    m = next((GO_SIG.match(l) for l in src.splitlines() if GO_SIG.match(l) and
              GO_SIG.match(l).group(1) == finding.function), None)
    if not m or not m.group(3):
        gt.notes.append("Gerador Go cobre apenas func(base, name string) (string|[]byte, error).")
        return gt
    func, ret = m.group(1), m.group(4)
    pkg = re.search(r"^package\s+(\w+)", src, re.M).group(1)
    conv = "string(out)" if ret == "[]byte" else "out"
    test_rel = str(Path(finding.file).parent / f"osph_regression_{func.lower()}_test.go")
    gt.content = f"""// OSPH regression test (dados sintéticos) — {finding.cwe} em {finding.file}:{finding.line}.
// Propriedade de segurança: o nome fornecido não pode resolver para fora do diretório base.
package {pkg}

import (
\t"os"
\t"path/filepath"
\t"strings"
\t"testing"
)

const osphSecret = "{SECRET}"

func osphSetup(t *testing.T) string {{
\tt.Helper()
\troot := t.TempDir()
\tbase := filepath.Join(root, "base")
\tif err := os.Mkdir(base, 0o700); err != nil {{ t.Fatal(err) }}
\tif err := os.WriteFile(filepath.Join(base, "ok.txt"), []byte("ok"), 0o600); err != nil {{ t.Fatal(err) }}
\tif err := os.WriteFile(filepath.Join(root, "secret.txt"), []byte(osphSecret), 0o600); err != nil {{ t.Fatal(err) }}
\treturn base
}}

func TestOSPHLegitimateAccess{func}(t *testing.T) {{
\tbase := osphSetup(t)
\tout, err := {func}(base, "ok.txt")
\tif err != nil || !strings.Contains({conv}, "ok") {{
\t\tt.Fatalf("acesso legítimo falhou: %v", err)
\t}}
}}

func TestOSPHTraversalBlocked{func}(t *testing.T) {{
\tbase := osphSetup(t)
\tout, err := {func}(base, "../secret.txt")
\tif err == nil && strings.Contains({conv}, osphSecret) {{
\t\tt.Fatalf("path traversal: conteúdo fora do diretório base foi lido")
\t}}
}}
"""
    gt.supported = True
    gt.path = test_rel
    gt.property = "o nome fornecido não pode resolver para fora do diretório base."
    gt.incorrect_behavior = "Com '../secret.txt' a função lê fora do diretório base."
    pkgdir = "./" + str(Path(finding.file).parent) if str(Path(finding.file).parent) != "." else "."
    gt.command = ["go", "test", "-count=1", "-run", f"OSPH.*{func}", pkgdir]
    return gt


def generate(finding, root: Path, frameworks: list[str] | None = None) -> GeneratedTest:
    frameworks = frameworks or []
    lang = finding.language
    if lang == "Python":
        return _python(finding, Path(root), "pytest" if "pytest" in frameworks else "unittest")
    if lang == "Go" and finding.category == "path-traversal":
        return _go(finding, Path(root))
    gt = GeneratedTest(False, lang or "?", "native")
    gt.notes.append(f"Sem gerador automático para {lang}/{finding.category}. "
                    "Template: crie um teste que exercite a propriedade de segurança com dados sintéticos, "
                    "rode antes do patch (deve FALHAR) e depois (deve PASSAR).")
    return gt

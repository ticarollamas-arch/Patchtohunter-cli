"""Intra-procedural source→sink data-flow for Python (stdlib `ast`).

Sources: HTTP request objects, input(), sys.argv, environment, and function
parameters (weaker: caller-controlled). Propagation: assignments, f-strings,
concatenation, .format, os.path.join, Path / x, method calls on tainted values.
Sanitizers recognised: int/float/bool, shlex.quote, secure_filename, basename,
and path confinement (resolve()+relative_to/is_relative_to/commonpath/parents).
A complete flow lets the finding be STATIC_SUPPORTED; it is still not REPRODUCED.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

HTTP_ATTRS = {"args", "form", "values", "json", "data", "files", "cookies", "headers", "GET", "POST",
              "body", "query_params", "path_params", "get_json", "stream"}
SANITIZERS = {"int", "float", "bool", "shlex.quote", "quote", "secure_filename", "os.path.basename",
              "basename", "escape", "html.escape", "uuid.UUID", "ipaddress.ip_address"}

SINKS = {
    # name: (category, cwe, title, area, arg_index or None = any)
    "eval": ("code-execution", "CWE-95", "Dado controlado chega a eval()", "input_validation"),
    "exec": ("code-execution", "CWE-95", "Dado controlado chega a exec()", "input_validation"),
    "os.system": ("command-injection", "CWE-78", "Dado controlado chega a os.system()", "trust_boundary"),
    "os.popen": ("command-injection", "CWE-78", "Dado controlado chega a os.popen()", "trust_boundary"),
    "pickle.loads": ("deserialization", "CWE-502", "Dado controlado desserializado com pickle", "trust_boundary"),
    "pickle.load": ("deserialization", "CWE-502", "Dado controlado desserializado com pickle", "trust_boundary"),
    "yaml.load": ("deserialization", "CWE-502", "Dado controlado em yaml.load", "trust_boundary"),
    "open": ("path-traversal", "CWE-22", "Caminho controlado chega a open()", "input_validation"),
    "send_file": ("path-traversal", "CWE-22", "Caminho controlado chega a send_file()", "input_validation"),
    "os.remove": ("path-traversal", "CWE-22", "Caminho controlado chega a os.remove()", "file_integrity"),
    "os.unlink": ("path-traversal", "CWE-22", "Caminho controlado chega a os.unlink()", "file_integrity"),
    "shutil.rmtree": ("path-traversal", "CWE-22", "Caminho controlado chega a shutil.rmtree()", "file_integrity"),
    "requests.get": ("ssrf", "CWE-918", "URL controlada em requests.get()", "trust_boundary"),
    "requests.post": ("ssrf", "CWE-918", "URL controlada em requests.post()", "trust_boundary"),
    "urllib.request.urlopen": ("ssrf", "CWE-918", "URL controlada em urlopen()", "trust_boundary"),
    "urlopen": ("ssrf", "CWE-918", "URL controlada em urlopen()", "trust_boundary"),
    "render_template_string": ("ssti", "CWE-1336", "Template controlado em render_template_string()",
                               "input_validation"),
}
SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
              "subprocess.check_call"}
PATH_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir"}
SQL_METHODS = {"execute", "executemany", "raw"}


def dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted(node.func)
    return ""


@dataclass
class Taint:
    origin: str        # description
    line: int
    strong: bool       # True = HTTP/input/argv; False = parameter / env
    chain: list


class FuncFlow(ast.NodeVisitor):
    def __init__(self, fn: ast.FunctionDef, lines: list[str]):
        self.fn, self.lines = fn, lines
        self.tainted: dict[str, Taint] = {}
        self.flows: list[dict] = []
        self.confined = self._has_confinement()
        for a in fn.args.args + fn.args.kwonlyargs:
            if a.arg not in ("self", "cls"):
                self.tainted[a.arg] = Taint(f"parâmetro `{a.arg}` de {fn.name}()", fn.lineno, False,
                                            [self._step(fn.lineno, "source")])

    def _code(self, line: int) -> str:
        return self.lines[line - 1].strip()[:200] if 0 < line <= len(self.lines) else ""

    def _step(self, line: int, role: str) -> dict:
        return {"line": line, "code": self._code(line), "role": role}

    def _extend(self, t: "Taint", line: int, role: str = "propagation") -> list:
        if t.chain and t.chain[-1]["line"] == line:
            return list(t.chain)
        return t.chain + [self._step(line, role)]

    def _has_confinement(self) -> bool:
        src = ast.unparse(self.fn) if hasattr(ast, "unparse") else ""
        return ("resolve()" in src and any(k in src for k in ("relative_to", "is_relative_to", "commonpath",
                                                              ".parents", "startswith")))

    # ---------------------------------------------------------------- taint query
    def source_of(self, node) -> Taint | None:
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.tainted.get(node.id)
        if isinstance(node, ast.Attribute):
            d = dotted(node)
            if d.startswith("request.") and node.attr in HTTP_ATTRS or d in ("sys.argv",):
                return Taint(f"`{d}`", node.lineno, True, [self._step(node.lineno, "source")])
            if d.startswith("os.environ"):
                return Taint(f"`{d}`", node.lineno, False, [self._step(node.lineno, "source")])
            return self.source_of(node.value)
        if isinstance(node, ast.Subscript):
            return self.source_of(node.value)
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            if name in SANITIZERS or name.split(".")[-1] in {"quote", "secure_filename", "basename"}:
                return None
            if name == "input" or name.startswith("request.") and name.split(".")[-1] in HTTP_ATTRS:
                return Taint(f"`{name}()`", node.lineno, True, [self._step(node.lineno, "source")])
            if name in ("os.environ.get", "os.getenv"):
                return Taint(f"`{name}()`", node.lineno, False, [self._step(node.lineno, "source")])
            for a in list(node.args) + [k.value for k in node.keywords]:
                t = self.source_of(a)
                if t:
                    return t
            if isinstance(node.func, ast.Attribute):
                return self.source_of(node.func.value)
            return None
        if isinstance(node, (ast.BinOp,)):
            # for `base / part` and `prefix + part` the right operand is usually the attacker-controlled piece
            return self.source_of(node.right) or self.source_of(node.left)
        if isinstance(node, ast.JoinedStr):
            for v in node.values:
                t = self.source_of(getattr(v, "value", None)) if isinstance(v, ast.FormattedValue) else None
                if t:
                    return t
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for e in node.elts:
                t = self.source_of(e)
                if t:
                    return t
        if isinstance(node, ast.Dict):
            for v in node.values:
                t = self.source_of(v)
                if t:
                    return t
        if isinstance(node, ast.IfExp):
            return self.source_of(node.body) or self.source_of(node.orelse)
        return None

    # ---------------------------------------------------------------- propagation
    def _assign(self, targets, value, line):
        t = self.source_of(value)
        names = []
        for tg in targets:
            for n in ast.walk(tg):
                if isinstance(n, ast.Name):
                    names.append(n.id)
        for n in names:
            if t:
                self.tainted[n] = Taint(t.origin, t.line, t.strong, self._extend(t, line))
            elif n in self.tainted:
                del self.tainted[n]      # overwritten with clean value

    def visit_Assign(self, node):
        self.generic_visit(node)
        self._assign(node.targets, node.value, node.lineno)

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        if node.value is not None:
            self._assign([node.target], node.value, node.lineno)

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        t = self.source_of(node.value)
        if t and isinstance(node.target, ast.Name):
            self.tainted[node.target.id] = Taint(t.origin, t.line, t.strong,
                                                 t.chain + [self._step(node.lineno, "propagation")])

    def visit_For(self, node):
        t = self.source_of(node.iter)
        if t:
            for n in ast.walk(node.target):
                if isinstance(n, ast.Name):
                    self.tainted[n.id] = Taint(t.origin, t.line, t.strong,
                                               t.chain + [self._step(node.lineno, "propagation")])
        self.generic_visit(node)

    def visit_With(self, node):
        for item in node.items:
            if item.optional_vars is not None:
                self._assign([item.optional_vars], item.context_expr, node.lineno)
        self.generic_visit(node)

    # ---------------------------------------------------------------- sinks
    def visit_Call(self, node):
        self.generic_visit(node)
        name = dotted(node.func)
        short = name.split(".")[-1]
        hit = None
        if name in SINKS or short in ("send_file", "render_template_string", "urlopen"):
            key = name if name in SINKS else short
            for a in list(node.args[:1]) + [k.value for k in node.keywords if k.arg in ("path", "url", "source")]:
                t = self.source_of(a)
                if t:
                    hit = (SINKS[key], t)
                    break
            if name == "yaml.load" and any(k.arg == "Loader" and "Safe" in dotted(k.value) for k in node.keywords):
                hit = None
        elif name in SUBPROCESS and node.args:
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                        for k in node.keywords)
            first = node.args[0]
            t = self.source_of(first)
            if t and (shell or isinstance(first, (ast.JoinedStr, ast.BinOp, ast.Name))):
                title = "Dado controlado em subprocess com shell=True" if shell else \
                    "Dado controlado define o comando/argumentos do subprocess"
                hit = (("command-injection", "CWE-78", title, "trust_boundary"), t)
        elif short in SQL_METHODS and node.args:
            first = node.args[0]
            if isinstance(first, (ast.JoinedStr, ast.BinOp)) or (isinstance(first, ast.Call) and
                                                                 dotted(first.func).endswith("format")):
                t = self.source_of(first)
                if t:
                    hit = (("sql-injection", "CWE-89", "Dado controlado formatado dentro de SQL",
                            "input_validation"), t)
        elif short in PATH_METHODS and isinstance(node.func, ast.Attribute):
            t = self.source_of(node.func.value)
            if t:
                hit = (("path-traversal", "CWE-22", f"Caminho controlado usado em .{short}()", "input_validation"), t)
        if hit:
            (cat, cwe, title, area), t = hit
            if cat == "path-traversal" and self.confined:
                return   # confinement check present in the function
            self.flows.append({"category": cat, "cwe": cwe, "title": title, "area": area,
                               "line": node.lineno, "function": self.fn.name, "source": t.origin,
                               "strong_source": t.strong,
                               "flow": self._extend(t, node.lineno, "sink")})


def analyze_python(text: str) -> tuple[list[dict], list[dict], str | None]:
    """Returns (flows, symbols, syntax_error)."""
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return [], [], f"SyntaxError linha {e.lineno}: {e.msg}"
    lines = text.splitlines()
    flows, symbols = [], []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.append({"name": node.name, "line": node.lineno, "kind": "function"})
            ff = FuncFlow(node, lines)
            for stmt in node.body:
                ff.visit(stmt)
            flows.extend(ff.flows)
        elif isinstance(node, ast.ClassDef):
            symbols.append({"name": node.name, "line": node.lineno, "kind": "class"})
    # de-duplicate (nested functions are visited twice)
    seen, uniq = set(), []
    for f in flows:
        k = (f["line"], f["cwe"], f["function"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq, symbols, None

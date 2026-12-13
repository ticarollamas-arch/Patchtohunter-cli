import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
EXAMPLE = ROOT / "examples" / "synthetic_vuln"


def fresh_home() -> str:
    d = tempfile.mkdtemp(prefix="osph-test-")
    os.environ["OSPH_HOME"] = d
    return d


def engine(auto_confirm=True):
    fresh_home()
    from osph.agents.orchestrator import Engine, NullUI
    ui = NullUI(auto_confirm=auto_confirm)
    return Engine(ui=ui), ui


def wait(e, timeout=120):
    t = e.tasks.latest()
    e.tasks.wait_state(t, ("done", "failed", "stopped"), timeout)
    return t


def make_project(n_files=60, vuln=True) -> Path:
    d = Path(tempfile.mkdtemp(prefix="osph-proj-"))
    for i in range(n_files):
        (d / f"mod{i:03d}.py").write_text(f"def f{i}(x):\n    return x + {i}\n")
    if vuln:
        (d / "zz_handler.py").write_text(
            "import subprocess\nfrom flask import request\n\ndef run():\n    name = request.args.get('n')\n"
            "    subprocess.run('echo ' + name, shell=True)\n")
    return d

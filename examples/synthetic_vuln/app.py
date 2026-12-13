"""Synthetic example ONLY. Intentionally vulnerable path join for OSPH demo/tests."""
from pathlib import Path

BASE = Path("/tmp/osph-demo-base")

def read_user_file(base, user_input):
    # VULNERABLE (synthetic): no confinement check, ../ escapes base.
    path = Path(base) / user_input
    return path.read_text(encoding="utf-8")

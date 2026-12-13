"""Drives the real `osph` terminal UI inside a pseudo-terminal: types messages,
presses Ctrl+P / F8 during a running analysis, talks while paused and resumes."""
import os
import pty
import re
import select
import subprocess
import sys
import time
import unittest

from helpers import ROOT, fresh_home, make_project

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[()][0-9A-Za-z]|\r")


class PtyOSPH:
    def __init__(self, home):
        self.master, slave = pty.openpty()
        os.set_blocking(self.master, False)
        env = dict(os.environ, OSPH_HOME=home, PYTHONPATH=str(ROOT), COLUMNS="120", LINES="40", TERM="xterm-256color",
                   PROMPT_TOOLKIT_NO_CPR="1")
        for k in list(env):
            if k.endswith("_API_KEY") or k in ("HF_TOKEN", "GITHUB_TOKEN", "GITHUB_MODELS_TOKEN"):
                env.pop(k)
        self.p = subprocess.Popen([sys.executable, "-m", "osph"], stdin=slave, stdout=slave, stderr=slave,
                                  env=env, cwd=str(ROOT), start_new_session=True)
        os.close(slave)
        self.buf = ""

    def read(self, t=0.2):
        end = time.time() + t
        while time.time() < end:
            r, _, _ = select.select([self.master], [], [], 0.05)
            if r:
                try:
                    self.buf += os.read(self.master, 65536).decode(errors="replace")
                except (BlockingIOError, OSError):
                    pass
        return ANSI.sub("", self.buf)

    def expect(self, pattern, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            text = self.read(0.2)
            if re.search(pattern, text):
                return text
        raise AssertionError(f"timeout esperando {pattern!r}; saída final:\n{self.read(0)[-3000:]}")

    def send(self, data: str | bytes):
        os.write(self.master, data if isinstance(data, bytes) else data.encode())

    def line(self, text):
        self.send(text + "\r")

    def close(self):
        try:
            self.line("/quit")
            self.p.wait(10)
        except Exception:  # noqa: BLE001
            self.p.kill()


class TestTerminal(unittest.TestCase):
    def test_conversation_pause_and_resume_with_ctrl_p(self):
        home = fresh_home()
        proj = make_project(4000)
        t = PtyOSPH(home)
        try:
            t.expect(r"OPENSOURCE PATCH HUNTER 2\.3")
            out = t.expect(r"Qual projeto open source vamos pesquisar hoje")
            self.assertIn("CyberHuntLab — Ana Caroline Lamas", out)
            self.assertIn("Open Source Security Engineering & Patch Rewards", out)
            for label in ("Provider:", "Model:", "Session:", "Status:"):
                self.assertIn(label, out)
            t.line("oi")
            t.expect(r"Olá, Ana! Como posso ajudar\?")
            t.line(f"analisa essa pasta {proj}")
            t.expect(r"static ·", timeout=60)                  # live status line during the scan
            t.send(b"\x10")                                    # Ctrl+P
            t.expect(r"Pesquisa pausada\. Seu progresso foi salvo\. Precisa de alguma coisa, Ana\?", timeout=30)
            t.line("Qual arquivo você está analisando?")
            t.expect(r"estado real: paused", timeout=20)
            t.line("Quanto da análise já foi concluído?")
            t.expect(r"Arquivos percorridos: \d+ de", timeout=20)
            t.line("Pode continuar.")
            t.expect(r"Retomando de onde parei", timeout=20)
            t.send(b"\x1b[19~")                                # F8 pauses again
            t.expect(r"(?s)(Pesquisa pausada\. Seu progresso.*){2}", timeout=30)
            t.line("pode continuar")
            t.expect(r"Concluído — \*?\*?osph-proj", timeout=240)
            t.line("o que você encontrou?")
            t.expect(r"zz_handler\.py:6", timeout=20)
        finally:
            t.close()

    def test_typing_during_task_is_not_swallowed(self):
        home = fresh_home()
        proj = make_project(3000)
        t = PtyOSPH(home)
        try:
            t.expect(r"Qual projeto open source vamos pesquisar hoje")
            t.line(f"analisa {proj}")
            t.expect(r"static ·", timeout=60)
            t.line("qual é a severidade?")            # typed while the scan runs
            t.expect(r"Concluído — ", timeout=240)
            t.expect(r"Severidade sugerida", timeout=30)
        finally:
            t.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
